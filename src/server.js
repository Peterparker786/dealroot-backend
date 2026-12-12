require("dotenv").config();

const crypto = require("crypto");
const net = require("net");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const nodemailer = require("nodemailer");
const jwt = require("jsonwebtoken");
const mongoose = require("mongoose");
const Razorpay = require("razorpay");
const multer = require("multer");
const { v2: cloudinary } = require("cloudinary");
const {
  DROPSHIP_PLATFORMS,
  fetchImageBuffer,
  fetchSourcePage,
  fetchSourceProduct,
  marginLabelFor,
  parsePrice,
  parseStock,
  platformForUrl,
  sellingPriceFor,
  createDropshipSyncService,
} = require("./dropship-sync");
const { fetchDigihaatRenderedProduct } = require("./digihaat-render");
const {
  getMetaCapiConfig,
  retryPendingMetaPurchases,
  sanitizeTrackingInput,
  sendPurchaseConversionForOrder,
} = require("./utils/metaCapi");
const {
  calculateAutoCashback,
  ensureDefaultPublicCoupons,
  formatPublicCoupons,
} = require("./utils/publicCoupons");

// Escapes user-provided text before it is placed inside HTML emails.
const xmlEscape = (value) =>
  String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");

const app = express();
// Email transport — Render free tier blocks outbound SMTP ports (25/465/587),
// so production uses the Brevo HTTPS API (port 443) when BREVO_API_KEY is set.
// Local development falls back to Gmail SMTP via nodemailer.
const smtpTransporter =
  process.env.EMAIL_USER && process.env.EMAIL_PASS
    ? nodemailer.createTransport({
        host: "smtp.gmail.com",
        port: 587,
        secure: false, // STARTTLS on port 587 (more cloud-friendly than 465)
        auth: {
          user: process.env.EMAIL_USER,
          pass: process.env.EMAIL_PASS,
        },
        connectionTimeout: 15000,
        greetingTimeout: 15000,
        socketTimeout: 20000,
      })
    : null;

// Free mailbox providers publish DMARC policies for their own domain, so an
// email "from" @gmail.com sent through a third-party relay (Brevo) fails
// authentication at providers like Gmail and gets deferred as "Delivery
// incomplete". The sender must be an address on the store's own domain.
const FREE_MAIL_DOMAINS =
  /@(gmail|googlemail|yahoo|outlook|hotmail|live|rediffmail|aol|proton|icloud)\./i;

const brevoSenderEmail = () =>
  String(
    process.env.BREVO_SENDER_EMAIL ||
      process.env.EMAIL_USER ||
      "dealroot.store@gmail.com"
  ).trim();

// A Gmail/Yahoo/Outlook "from" address is rejected by Brevo for this store's
// own domain (DMARC), and every order notification then fails silently. Say it
// loudly at boot so it shows up in the Render logs instead of only in a
// customer complaint that "no email came".
if (
  process.env.BREVO_API_KEY &&
  FREE_MAIL_DOMAINS.test(brevoSenderEmail())
) {
  console.warn(
    `Email sender "${brevoSenderEmail()}" is a free mailbox provider — Brevo will reject it. Set BREVO_SENDER_EMAIL to an address on the store's verified domain.`
  );
}

async function brevoSendMail({ from, to, subject, html, text, replyTo, headers }) {
  // A key pasted into a dashboard often carries a trailing newline or space.
  // Brevo rejects such a key with 401, so always send the trimmed value.
  const key = String(process.env.BREVO_API_KEY || "").trim();
  if (!key) throw new Error("BREVO_API_KEY is not set");
  const https = require("https");

  // Replies should reach the real inbox even when the sender is a no-reply
  // address on the store's domain.
  const replyAddress = String(
    replyTo || process.env.EMAIL_REPLY_TO || process.env.EMAIL_USER || ""
  ).trim();

  const body = JSON.stringify({
    sender: {
      email: brevoSenderEmail(),
      name: "DEALROOT Beauty",
    },
    ...(replyAddress ? { replyTo: { email: replyAddress } } : {}),
    to: [{ email: to }],
    subject,
    htmlContent: html,
    ...(text ? { textContent: text } : {}),
    ...(headers && Object.keys(headers).length ? { headers } : {}),
  });
  return new Promise((resolve, reject) => {
    const req = https.request(
      "https://api.brevo.com/v3/smtp/email",
      {
        method: "POST",
        headers: {
          "api-key": key,
          "content-type": "application/json",
          accept: "application/json",
        },
        timeout: 20000,
      },
      (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => {
          if (res.statusCode >= 200 && res.statusCode < 300) {
            let msgId = "brevo:" + Date.now();
            try {
              msgId = JSON.parse(d).messageId || msgId;
            } catch (_) {}
            resolve({ messageId: msgId });
          } else {
            reject(
              new Error("Brevo API HTTP " + res.statusCode + ": " + d.slice(0, 300))
            );
          }
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("Brevo API timed out")));
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

function brevoVerify() {
  const key = String(process.env.BREVO_API_KEY || "").trim();
  if (!key) return Promise.reject(new Error("BREVO_API_KEY is not set"));
  const https = require("https");
  return new Promise((resolve, reject) => {
    https
      .get(
        "https://api.brevo.com/v3/account",
        {
          headers: { "api-key": key, accept: "application/json" },
          timeout: 15000,
        },
        (res) => {
          let d = "";
          res.on("data", (c) => (d += c));
          res.on("end", () => {
            if (res.statusCode === 200) resolve(true);
            else
              reject(
                new Error(
                  "Brevo API key rejected (HTTP " +
                    res.statusCode +
                    ")" +
                    // Brevo's own reason: "Key not found", "Unauthorized IP", …
                    (d ? " — " + String(d).slice(0, 160) : "")
                )
              );
          });
        }
      )
      .on("error", reject);
  });
}

// Reserved domains (RFC 2606) and malformed addresses can never receive mail.
// Sending to them only bounces the notice back into the store's inbox — the
// "Address not found" / "Delivery incomplete" mails — so skip them instead.
const UNDELIVERABLE_EMAIL =
  /^[^@\s]+@(?:[^@\s.]+\.)*(?:example\.(?:com|net|org)|invalid|test|localhost)$/i;

const isDeliverableEmail = (email) => {
  const value = String(email || "").trim();

  return (
    /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value) &&
    !UNDELIVERABLE_EMAIL.test(value)
  );
};

// Provider-aware transport: same sendMail/verify interface used everywhere.
const transporter = {
  async sendMail(opts) {
    const requested = Array.isArray(opts?.to)
      ? opts.to.map((value) => String(value).trim())
      : [String(opts?.to || "").trim()];
    const deliverable = requested.filter(isDeliverableEmail);

    if (!deliverable.length) {
      console.warn(
        `Email skipped — undeliverable recipient: ${
          requested.join(", ") || "(empty)"
        }`
      );
      return { skipped: true, messageId: null };
    }

    const safeOpts = {
      ...opts,
      to: Array.isArray(opts.to) ? deliverable : deliverable[0],
    };

    if (process.env.BREVO_API_KEY) return brevoSendMail(safeOpts);
    if (!smtpTransporter)
      throw new Error(
        "No email transport configured (set BREVO_API_KEY or EMAIL_USER/EMAIL_PASS)"
      );
    return smtpTransporter.sendMail(safeOpts);
  },
  async verify() {
    if (process.env.BREVO_API_KEY) return brevoVerify();
    if (!smtpTransporter)
      throw new Error("EMAIL_USER / EMAIL_PASS missing");
    return smtpTransporter.verify();
  },
};
async function sendOTP(
  email,
  otp,
  subject = "Dealroot Password Reset OTP",
  heading = "Reset your password",
  intro = "Your Dealroot verification code is:"
) {
  await transporter.sendMail({
    from: `"Dealroot" <${process.env.EMAIL_USER}>`,
    to: email,
    subject,
    html: `
      <div style="font-family:Arial;padding:30px">
        <h2>${heading}</h2>

        <p>${intro}</p>

        <h1 style="
          letter-spacing:8px;
          color:#2563eb;
        ">
          ${otp}
        </h1>

        <p>This OTP will expire in 10 minutes.</p>

        <p>If you didn't request this, ignore this email.</p>
      </div>
    `,
  });
}

// Send order confirmation emails: one to the customer (Amazon/Nykaa style)
// and one to the store owner so they know an order was placed.
async function sendOrderEmails(order) {
  if (!order) return;

  let customerEmail = String(order.customer?.email || "").trim();

  // The account lookup is a convenience only — if it fails, the owner still
  // has to be told about the order.
  if (!customerEmail && order.user) {
    try {
      customerEmail = String(
        (await User.findOne({ _id: order.user }).select("email"))?.email || ""
      ).trim();
    } catch (error) {
      console.error("Order email account lookup failed:", error.message);
    }
  }

  const ownerEmail = String(process.env.ADMIN_EMAIL || "").trim();
  const senderEmail =
    String(process.env.EMAIL_USER || "").trim() ||
    String(process.env.BREVO_SENDER_EMAIL || "").trim() ||
    "no-reply@dealroot.store";
  const from = `"DEALROOT Beauty" <${senderEmail}>`;

  const money = (n) => `₹${Number(n || 0).toLocaleString("en-IN")}`;
  const paymentLabel =
    order.paymentMethod === "razorpay" ? "Paid online (Razorpay)" : "Cash on Delivery";

  const itemsHtml = (order.items || [])
    .map(
      (item) => `
        <tr>
          <td style="padding:10px 12px;border-bottom:1px solid #eee;font-size:13px;color:#333;">
            <strong>${xmlEscape(item.title)}</strong><br/>
            <span style="color:#999;font-size:12px;">${xmlEscape(item.brand || "")} &bull; Qty: ${item.quantity}</span>
          </td>
          <td style="padding:10px 12px;border-bottom:1px solid #eee;font-size:13px;color:#333;text-align:right;white-space:nowrap;">${money(item.subtotal)}</td>
        </tr>`
    )
    .join("");

  const trackUrl =
    seoSiteUrl + "/track?order=" + encodeURIComponent(order.orderNumber || "");

  const summaryHtml = `
    <tr><td style="padding:6px 12px;font-size:13px;color:#666;">Item total</td><td style="padding:6px 12px;font-size:13px;color:#333;text-align:right;">${money((order.totalAmount || 0) - (order.deliveryFee || 0))}</td></tr>
    <tr><td style="padding:6px 12px;font-size:13px;color:#666;">Delivery fee</td><td style="padding:6px 12px;font-size:13px;color:#333;text-align:right;">${order.deliveryFee ? money(order.deliveryFee) : "FREE"}</td></tr>
    <tr><td style="padding:10px 12px;font-size:15px;font-weight:700;color:#111;">Order total</td><td style="padding:10px 12px;font-size:15px;font-weight:700;color:#111;text-align:right;">${money(order.totalAmount)}</td></tr>
    ${order.discountAmount
      ? `<tr><td colspan="2" style="padding:12px 12px 2px;font-size:13px;color:#7c3aed;font-weight:600;">🎉 You'll earn ${money(order.discountAmount)} cashback${order.couponCode ? ` (code ${order.couponCode})` : ""} — added to your wallet after delivery.</td></tr>`
      : ""}
  `;

  const address = order.customer || {};

  const customerSubject = `Thank you for your order ${order.orderNumber}`;
  const customerHtml = `
    <div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;background:#fff;">
      <div style="background:#e21c48;padding:24px 28px;text-align:center;">
        <h1 style="color:#fff;margin:0;font-size:22px;">DEALROOT BEAUTY</h1>
        <p style="color:#ffe4e9;margin:6px 0 0;font-size:13px;">Thank you for placing your order!</p>
      </div>
      <div style="padding:28px;">
        <p style="font-size:14px;color:#333;">Hi ${xmlEscape(address.name || "there")},</p>
        <p style="font-size:14px;color:#555;line-height:1.6;">
          Your order has been received and is being processed. Here are your order details:
        </p>
        <div style="background:#fff5f7;border:1px solid #ffd6de;border-radius:10px;padding:14px 18px;margin:18px 0;">
          <span style="font-size:12px;color:#999;display:block;">ORDER ID</span>
          <strong style="font-size:18px;color:#e21c48;">${order.orderNumber}</strong>
          <span style="font-size:12px;color:#999;display:block;margin-top:8px;">PAYMENT</span>
          <span style="font-size:14px;color:#333;">${paymentLabel}</span>
        </div>
        <table style="width:100%;border-collapse:collapse;">
          <thead><tr><th style="text-align:left;padding:8px 12px;background:#fafafa;font-size:12px;color:#999;text-transform:uppercase;">Item</th><th style="text-align:right;padding:8px 12px;background:#fafafa;font-size:12px;color:#999;text-transform:uppercase;">Amount</th></tr></thead>
          <tbody>${itemsHtml}${summaryHtml}</tbody>
        </table>
        <div style="background:#fafafa;border-radius:10px;padding:14px 18px;margin:20px 0;">
          <strong style="font-size:12px;color:#999;display:block;margin-bottom:6px;">DELIVER TO</strong>
          <p style="margin:0;font-size:13px;color:#333;line-height:1.6;">
            ${xmlEscape(address.name || "")}<br/>${xmlEscape(address.address || "")}<br/>${xmlEscape(address.city || "")}, ${xmlEscape(address.state || "")} ${xmlEscape(address.pincode || "")}<br/>Phone: ${xmlEscape(address.phone || "")}
          </p>
        </div>
        <a href="${trackUrl}" style="display:block;text-align:center;background:#e21c48;color:#fff;text-decoration:none;padding:14px;border-radius:999px;font-size:14px;font-weight:700;">Track Your Order</a>
        <p style="font-size:12px;color:#999;margin-top:20px;line-height:1.6;text-align:center;">
          Questions? Reach us at dealroot.store@gmail.com or @Tom_andrew72 on Telegram.
        </p>
      </div>
    </div>
  `;

  const ownerSubject = `🛒 New order placed: ${order.orderNumber}`;
  const ownerHtml = `
    <div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;background:#fff;">
      <div style="background:#111;padding:22px 28px;text-align:center;">
        <h1 style="color:#fff;margin:0;font-size:20px;">🛒 New Order Placed</h1>
        <p style="color:#aaa;margin:6px 0 0;font-size:13px;">A customer just placed an order on DEALROOT</p>
      </div>
      <div style="padding:28px;">
        <div style="background:#fff5f7;border:1px solid #ffd6de;border-radius:10px;padding:14px 18px;margin-bottom:18px;">
          <strong style="font-size:16px;color:#e21c48;">${order.orderNumber}</strong><br/>
          <span style="font-size:12px;color:#666;">${new Date(order.createdAt || Date.now()).toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" })}</span><br/>
          <span style="font-size:13px;color:#333;">${paymentLabel} &bull; Total ${money(order.totalAmount)}</span>
        </div>
        <p style="font-size:13px;color:#555;margin:0 0 4px;"><strong>Customer:</strong> ${xmlEscape(address.name || "")} (${xmlEscape(customerEmail || "no email")})</p>
        <p style="font-size:13px;color:#555;margin:0 0 4px;"><strong>Phone:</strong> ${xmlEscape(address.phone || "-")}</p>
        <p style="font-size:13px;color:#555;margin:0 0 16px;"><strong>Address:</strong> ${xmlEscape(address.address || "")}, ${xmlEscape(address.city || "")}, ${xmlEscape(address.state || "")} ${xmlEscape(address.pincode || "")}</p>
        <table style="width:100%;border-collapse:collapse;">
          <thead><tr><th style="text-align:left;padding:8px 12px;background:#fafafa;font-size:12px;color:#999;text-transform:uppercase;">Item</th><th style="text-align:right;padding:8px 12px;background:#fafafa;font-size:12px;color:#999;text-transform:uppercase;">Amount</th></tr></thead>
          <tbody>${itemsHtml}${summaryHtml}</tbody>
        </table>
      </div>
    </div>
  `;

  const send = (to, subject, html) =>
    transporter.sendMail({ from, to, subject, html });

  // Both mails are sent independently: one bad customer address (bounce,
  // rejected sender, provider hiccup) must never stop the owner's order
  // notification from going out.
  const tasks = [];

  if (customerEmail) {
    tasks.push(
      send(customerEmail, customerSubject, customerHtml).catch((error) =>
        console.error(
          `Order email to customer failed (${customerEmail}):`,
          error.message
        )
      )
    );
  }

  if (ownerEmail) {
    tasks.push(
      send(ownerEmail, ownerSubject, ownerHtml).catch((error) => {
        console.error(
          `Order notification to store owner failed (${ownerEmail}):`,
          error.message
        );
        throw error;
      })
    );
  }

  await Promise.allSettled(tasks);
}

// Tell a customer that someone used the referral coupon code the admin
// assigned to them, and how much the admin just approved into their wallet.
// Called from the admin's "Approve" action on a pending referral bonus —
// not at order time, since nothing is credited (or certain) until approved.
async function sendReferralBonusEmail(walletTxn) {
  if (!walletTxn) return;

  const owner = await User.findById(walletTxn.user).select(
    "name email walletBalance"
  );

  if (!owner) return;

  const from = `"DEALROOT Beauty" <${process.env.EMAIL_USER}>`;
  const money = (n) => `₹${Number(n || 0).toLocaleString("en-IN")}`;
  const buyerName = walletTxn.buyerName || "A customer";

  const html = `
    <div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;background:#fff;">
      <div style="background:#7c3aed;padding:24px 28px;text-align:center;">
        <h1 style="color:#fff;margin:0;font-size:22px;">🎉 Your code just earned you cashback!</h1>
      </div>
      <div style="padding:28px;">
        <p style="font-size:14px;color:#333;">Hi ${owner.name || "there"},</p>
        <p style="font-size:14px;color:#555;line-height:1.6;">
          <strong>${buyerName}</strong> used your code <strong>${walletTxn.couponCode}</strong> on order ${walletTxn.orderNumber}, and it's been approved.
        </p>
        <div style="background:#f5f3ff;border:1px solid #ddd6fe;border-radius:10px;padding:14px 18px;margin:18px 0;">
          <span style="font-size:12px;color:#7c3aed;display:block;">ADDED TO YOUR WALLET</span>
          <strong style="font-size:22px;color:#7c3aed;">${money(walletTxn.amount)}</strong>
          <span style="font-size:12px;color:#999;display:block;margin-top:8px;">New wallet balance: ${money(owner.walletBalance)}</span>
        </div>
        <p style="font-size:13px;color:#555;line-height:1.6;">
          This balance is automatically used towards your own "pay at delivery" amount the next time you order with DEALROOT.
        </p>
      </div>
    </div>
  `;

  await transporter.sendMail({
    from,
    to: owner.email,
    subject: `🎉 ${money(walletTxn.amount)} added to your DEALROOT wallet`,
    html,
  });
}

// Sent when the admin manually credits a customer's wallet (cashback,
// goodwill credit, compensation, etc.) from the Wallet tab — separate from
// the referral-bonus email above since there's no coupon/buyer involved.
async function sendAdminWalletCreditEmail({ user, amount, note, newBalance }) {
  if (!user?.email || !(amount > 0)) return;

  const from = `"DEALROOT Beauty" <${process.env.EMAIL_USER}>`;
  const money = (n) => `₹${Number(n || 0).toLocaleString("en-IN")}`;

  const html = `
    <div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;background:#fff;">
      <div style="background:#7c3aed;padding:24px 28px;text-align:center;">
        <h1 style="color:#fff;margin:0;font-size:22px;">🎉 Cashback added to your wallet!</h1>
      </div>
      <div style="padding:28px;">
        <p style="font-size:14px;color:#333;">Hi ${user.name || "there"},</p>
        <p style="font-size:14px;color:#555;line-height:1.6;">
          Our team has added some cashback/credit to your DEALROOT wallet.
        </p>
        <div style="background:#f5f3ff;border:1px solid #ddd6fe;border-radius:10px;padding:14px 18px;margin:18px 0;">
          <span style="font-size:12px;color:#7c3aed;display:block;">ADDED TO YOUR WALLET</span>
          <strong style="font-size:22px;color:#7c3aed;">${money(amount)}</strong>
          <span style="font-size:12px;color:#999;display:block;margin-top:8px;">New wallet balance: ${money(newBalance)}</span>
        </div>
        ${
          note
            ? `<p style="font-size:13px;color:#555;line-height:1.6;"><strong>Note:</strong> ${note}</p>`
            : ""
        }
        <p style="font-size:13px;color:#555;line-height:1.6;">
          This balance is automatically used towards your "pay at delivery" amount the next time you order with DEALROOT.
        </p>
      </div>
    </div>
  `;

  await transporter.sendMail({
    from,
    to: user.email,
    subject: `🎉 ${money(amount)} added to your DEALROOT wallet`,
    html,
  });
}

// Sent to the buyer themselves when the coupon they used on an order is
// credited to their wallet as cashback — fires automatically the moment
// that order is marked "delivered" (see the order-status endpoint).
async function sendOrderCashbackEmail({ user, order, amount, newBalance }) {
  if (!user?.email || !(amount > 0)) return;

  const from = `"DEALROOT Beauty" <${process.env.EMAIL_USER}>`;
  const money = (n) => `₹${Number(n || 0).toLocaleString("en-IN")}`;

  const html = `
    <div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;background:#fff;">
      <div style="background:#7c3aed;padding:24px 28px;text-align:center;">
        <h1 style="color:#fff;margin:0;font-size:22px;">🎉 Your cashback has landed!</h1>
      </div>
      <div style="padding:28px;">
        <p style="font-size:14px;color:#333;">Hi ${user.name || "there"},</p>
        <p style="font-size:14px;color:#555;line-height:1.6;">
          Your order <strong>${order.orderNumber}</strong> was delivered, and the cashback from coupon
          <strong>${order.couponCode}</strong> has been added to your DEALROOT wallet.
        </p>
        <div style="background:#f5f3ff;border:1px solid #ddd6fe;border-radius:10px;padding:14px 18px;margin:18px 0;">
          <span style="font-size:12px;color:#7c3aed;display:block;">CASHBACK CREDITED</span>
          <strong style="font-size:22px;color:#7c3aed;">${money(amount)}</strong>
          <span style="font-size:12px;color:#999;display:block;margin-top:8px;">New wallet balance: ${money(newBalance)}</span>
        </div>
        <p style="font-size:13px;color:#555;line-height:1.6;">
          This balance is automatically used towards your "pay at delivery" amount the next time you order with DEALROOT.
        </p>
      </div>
    </div>
  `;

  await transporter.sendMail({
    from,
    to: user.email,
    subject: `🎉 ${money(amount)} cashback credited — order ${order.orderNumber}`,
    html,
  });
}

// Credits an order's coupon cashback (discountAmount) to the buyer's wallet,
// exactly once. This only runs when the store owner asks for it from the
// admin Orders tab — nothing is credited automatically on delivery any more.
// Guarded by an atomic claim on cashbackCredited so a double click, or two
// concurrent requests, can never credit twice. Guest orders (no linked
// account) are skipped — there's no wallet to credit.
async function creditOrderCashback(order) {
  if (!order?.discountAmount || order.discountAmount <= 0 || !order.user) {
    return false;
  }

  const claimed = await Order.updateOne(
    { _id: order._id, cashbackCredited: false },
    { $set: { cashbackCredited: true } }
  );

  if (claimed.modifiedCount !== 1) return false; // already credited (or no such order)

  const buyer = await User.findByIdAndUpdate(
    order.user,
    { $inc: { walletBalance: order.discountAmount } },
    { new: true }
  );

  if (!buyer) return false;

  await WalletTransaction.create({
    user: buyer._id,
    type: "cashback",
    status: "approved",
    amount: order.discountAmount,
    order: order._id,
    orderNumber: order.orderNumber,
    orderAmount: order.totalAmount,
    couponCode: order.couponCode,
    note: `Cashback for order ${order.orderNumber}`,
    approvedAt: new Date(),
  });

  sendOrderCashbackEmail({
    user: buyer,
    order,
    amount: order.discountAmount,
    newBalance: buyer.walletBalance,
  }).catch((error) =>
    console.error("Order cashback email failed:", error.message)
  );

  return true;
}

// Reverses a delivered order's cashback when its return is approved — takes
// back whatever is still available in the wallet (never pushes it negative)
// and logs the reversal so the wallet ledger stays accurate.
async function reverseOrderCashback(order) {
  if (!order?.cashbackCredited || !order.discountAmount || !order.user) {
    return;
  }

  const claimed = await Order.updateOne(
    { _id: order._id, cashbackCredited: true },
    { $set: { cashbackCredited: false } }
  );

  if (claimed.modifiedCount !== 1) return; // already reversed

  const buyer = await User.findById(order.user).select("walletBalance name email");
  if (!buyer) return;

  const reversedAmount = roundMoney(
    Math.min(Math.max(0, buyer.walletBalance || 0), order.discountAmount)
  );

  if (reversedAmount > 0) {
    await User.updateOne(
      { _id: buyer._id },
      { $inc: { walletBalance: -reversedAmount } }
    );
  }

  await WalletTransaction.create({
    user: buyer._id,
    type: "cashback",
    status: "approved",
    amount: -reversedAmount,
    order: order._id,
    orderNumber: order.orderNumber,
    orderAmount: order.totalAmount,
    couponCode: order.couponCode,
    note: `Cashback reversed — order ${order.orderNumber} was returned`,
    approvedAt: new Date(),
  });
}

// ===== Personal referral program emails =====

async function sendReferralOwnerEmail({ owner, amount, maskedBuyerEmail, order, newBalance }) {
  if (!owner?.email || !(amount > 0)) return;

  const from = `"DEALROOT Beauty" <${process.env.EMAIL_USER}>`;
  const money = (n) => `₹${Number(n || 0).toLocaleString("en-IN")}`;

  const html = `
    <div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;background:#fff;">
      <div style="background:#7c3aed;padding:24px 28px;text-align:center;">
        <h1 style="color:#fff;margin:0;font-size:22px;">🎉 Someone used your referral code!</h1>
      </div>
      <div style="padding:28px;">
        <p style="font-size:14px;color:#333;">Hi ${owner.name || "there"},</p>
        <p style="font-size:14px;color:#555;line-height:1.6;">
          <strong>${maskedBuyerEmail}</strong> used your referral code
          <strong>${owner.referralCode}</strong> on an order that's now been delivered — your reward has
          been added to your DEALROOT wallet.
        </p>
        <div style="background:#f5f3ff;border:1px solid #ddd6fe;border-radius:10px;padding:14px 18px;margin:18px 0;">
          <span style="font-size:12px;color:#7c3aed;display:block;">REFERRAL REWARD CREDITED</span>
          <strong style="font-size:22px;color:#7c3aed;">${money(amount)}</strong>
          <span style="font-size:12px;color:#999;display:block;margin-top:8px;">New wallet balance: ${money(newBalance)}</span>
        </div>
        <p style="font-size:13px;color:#555;line-height:1.6;">
          You'll keep earning every time ${maskedBuyerEmail} places an order with DEALROOT.
        </p>
      </div>
    </div>
  `;

  await transporter.sendMail({
    from,
    to: owner.email,
    subject: `🎉 ${money(amount)} referral reward credited!`,
    html,
  });
}

// Credits a delivered order's personal-referral reward — only the code
// owner's share (REFERRAL_SHARE_PERCENT), since the buyer earns nothing
// automatically from an account
// link (they only earn cashback by applying an actual coupon code at
// checkout, handled separately). Guarded by its own atomic claim
// (referralOwnerCredited) so this can never be double-credited by a status
// toggle or a race.
async function creditReferralBonus(order) {
  if (!order?.referralShareAmount || order.referralShareAmount <= 0) return;

  // Code owner's share (REFERRAL_SHARE_PERCENT).
  if (order.referralOwnerUser) {
    const ownerClaim = await Order.updateOne(
      { _id: order._id, referralOwnerCredited: false },
      { $set: { referralOwnerCredited: true } }
    );

    if (ownerClaim.modifiedCount === 1) {
      const owner = await User.findByIdAndUpdate(
        order.referralOwnerUser,
        { $inc: { walletBalance: order.referralShareAmount } },
        { new: true }
      );

      if (owner) {
        const buyerUser = order.user
          ? await User.findById(order.user).select("email")
          : null;
        const maskedBuyerEmail = maskEmail(
          buyerUser?.email || order.customer?.email
        );

        await WalletTransaction.create({
          user: owner._id,
          type: "referral",
          status: "approved",
          amount: order.referralShareAmount,
          order: order._id,
          orderNumber: order.orderNumber,
          orderAmount: order.totalAmount,
          couponCode: order.referralCodeUsed,
          note: `${maskedBuyerEmail} used your code +₹${order.referralShareAmount}`,
          approvedAt: new Date(),
        });

        sendReferralOwnerEmail({
          owner,
          amount: order.referralShareAmount,
          maskedBuyerEmail,
          order,
          newBalance: owner.walletBalance,
        }).catch((error) =>
          console.error("Referral owner email failed:", error.message)
        );
      }
    }
  }
}

// Reverses a delivered order's personal-referral reward (owner side only —
// see creditReferralBonus) when its return is approved — takes back
// whatever is still available in the owner's wallet (never pushes it
// negative), mirroring reverseOrderCashback.
async function reverseReferralBonus(order) {
  if (!order?.referralShareAmount || order.referralShareAmount <= 0) return;

  if (order.referralOwnerCredited && order.referralOwnerUser) {
    const claimed = await Order.updateOne(
      { _id: order._id, referralOwnerCredited: true },
      { $set: { referralOwnerCredited: false } }
    );

    if (claimed.modifiedCount === 1) {
      const owner = await User.findById(order.referralOwnerUser).select("walletBalance");
      if (owner) {
        const reversedAmount = roundMoney(
          Math.min(Math.max(0, owner.walletBalance || 0), order.referralShareAmount)
        );
        if (reversedAmount > 0) {
          await User.updateOne(
            { _id: owner._id },
            { $inc: { walletBalance: -reversedAmount } }
          );
        }
        await WalletTransaction.create({
          user: owner._id,
          type: "referral",
          status: "approved",
          amount: -reversedAmount,
          order: order._id,
          orderNumber: order.orderNumber,
          orderAmount: order.totalAmount,
          couponCode: order.referralCodeUsed,
          note: `Referral reward reversed — order ${order.orderNumber} was returned`,
          approvedAt: new Date(),
        });
      }
    }
  }
}

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET,
});

console.log({
  cloud: process.env.CLOUDINARY_CLOUD_NAME,
  key: process.env.CLOUDINARY_API_KEY,
  secret: process.env.CLOUDINARY_API_SECRET ? "Loaded" : "Missing",
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 5 * 1024 * 1024, // 5MB
  },
});
const PORT = process.env.PORT || 5000;

// Returns uploads allow larger videos (photos + one video).
const returnUpload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 25 * 1024 * 1024, // 25MB
    files: 6, // up to 5 photos + 1 video
  },
});
const clientUrl = process.env.CLIENT_URL || "http://localhost:5173";
const jwtSecret = process.env.JWT_SECRET;
const razorpayKeyId = String(process.env.RAZORPAY_KEY_ID || "").trim();
const razorpayKeySecret = String(
  process.env.RAZORPAY_KEY_SECRET || ""
).trim();
const razorpayWebhookSecret = String(
  process.env.RAZORPAY_WEBHOOK_SECRET || ""
).trim();
const razorpay =
  razorpayKeyId && razorpayKeySecret
    ? new Razorpay({
        key_id: razorpayKeyId,
        key_secret: razorpayKeySecret,
      })
    : null;

if (
  !process.env.MONGODB_URI ||
  !jwtSecret ||
  !process.env.ADMIN_EMAIL ||
  !process.env.ADMIN_PASSWORD_HASH
) {
  throw new Error(
    "Missing MONGODB_URI, JWT_SECRET, ADMIN_EMAIL, or ADMIN_PASSWORD_HASH environment variable"
  );
}

app.set("trust proxy", 1);
app.use(helmet());
app.use(
  cors({
    origin: [
      "https://www.dealroot.store",
      "https://dealroot.store",
      "https://dealroot-shopping.vercel.app",
      "http://localhost:5173",
      "http://localhost:5174",
      "http://localhost:5175"
    ],
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
    credentials: true,
  })
);
app.use(
  "/api/payments/razorpay/webhook",
  express.raw({ type: "application/json", limit: "100kb" })
);
app.use(express.json({ limit: "100kb" }));

const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many login attempts. Please try again after 15 minutes.",
  },
});

const customerAuthLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many attempts. Please try again after 15 minutes.",
  },
});

const paymentLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many payment attempts. Please try again later.",
  },
});

// Order tracking is public (order number + phone/email), so it must not become
// an enumeration oracle: 30 lookups per IP per 10 minutes is plenty for a real
// customer and far too slow for guessing order numbers.
const trackOrderLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many tracking lookups. Please try again in a few minutes.",
  },
});

// Password reset hands out a 6-digit OTP; without a cap an attacker could walk
// the whole keyspace. 10 tries per 15 minutes per IP is enough for a customer.
const passwordResetLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many password reset attempts. Please try again after 15 minutes.",
  },
});

const allowedCategories = [
  "Skincare",
  "Makeup",
  "Haircare",
  "Fragrance",
  "Bath & Body",
];

const allowedDealTypes = ["none", "99", "199"];

const orderStatuses = [
  "placed",
  "confirmed",
  "packed",
  "shipped",
  "delivered",
  "cancelled",
  "returned",
  "not_delivered",
];
const couponSchema = new mongoose.Schema(
  
  {
    code: {
      type: String,
      unique: true,
      uppercase: true,
      trim: true,
    },

    discountType: {
      type: String,
      enum: ["percentage", "flat"],
      default: "percentage",
    },

    discountValue: Number,

    minimumOrder: {
      type: Number,
      default: 0,
    },

    maximumDiscount: {
      type: Number,
      default: 0,
    },

    // Which payment methods this coupon may be used with: "cod" (cash on
    // delivery) and/or "prepaid" (razorpay / already-paid). Both = no
    // restriction. Coupons created before this field existed keep working as
    // "both" — see couponAllowedPaymentModes() below.
    paymentModes: {
      type: [String],
      enum: ["cod", "prepaid"],
      default: ["cod", "prepaid"],
    },

    expiryDate: Date,

    active: {
      type: Boolean,
      default: true,
    },

    // Referral wallet linkage: when set, every successful order that uses
    // this coupon adds `referralBonus` to this user's wallet balance and
    // emails them that their code was used. The buyer still gets the normal
    // discount above — this is on top of that, not instead of it.
    assignedUserEmail: {
      type: String,
      default: "",
      trim: true,
      lowercase: true,
    },
    referralBonus: {
      type: Number,
      default: 0,
      min: 0,
    },
    usageCount: {
      type: Number,
      default: 0,
      min: 0,
    },
    maxUses: {
      type: Number,
      min: 1,
      default: null,
    },
  },
  { timestamps: true }
);
const bannerSchema = new mongoose.Schema(
  {
    title: {
      type: String,
      default: "Offer Banner",
      trim: true,
    },

    subtitle: {
      type: String,
      default: "",
      trim: true,
    },

    couponCode: {
      type: String,
      default: "",
      trim: true,
      uppercase: true,
    },

    buttonText: {
      type: String,
      default: "Shop Now",
      trim: true,
    },

    buttonLink: {
      type: String,
      default: "/products",
      trim: true,
    },

    image: {
      type: String,
      default: "",
    },

    active: {
      type: Boolean,
      default: true,
    },
  },
  { timestamps: true }
);

const productSchema = new mongoose.Schema(
  {
    brand: { type: String, required: true, trim: true },
    title: { type: String, required: true, trim: true },
    description: { type: String, default: "" },
    category: {
      type: String,
      required: true,
      trim: true,
    },
    price: { type: Number, required: true, min: 0 },
    mrp: { type: Number, required: true, min: 0 },
   rating: {
  type: Number,
  default: 0,
  min: 0,
  max: 5,
},

reviews: {
  type: Number,
  default: 0,
},
    images: [
  {
    type: String,
  },
],
    badge: { type: String, default: "" },
    stock: { type: Number, default: 20, min: 0 },
    isFeatured: { type: Boolean, default: false },
    // This product ships free: the store-wide delivery charge is waived for a
    // cart made up only of free-delivery products.
    freeDelivery: { type: Boolean, default: false },
    dealType: {
      type: String,
      enum: allowedDealTypes,
      default: "none",
      index: true,
    },
    marketplaceLinks: [
      {
        platform: { type: String, trim: true },
        url: { type: String, trim: true },
      },
    ],
    buyLink: { type: String, trim: true, default: "" },
    buyLinkLabel: { type: String, trim: true, default: "Buy Now" },
    buyLinkTerms: { type: String, trim: true, default: "" },
    // Offer TNC / T&C shown on the product card. Without this field
    // Mongoose strict mode silently dropped it on save.
    tnc: { type: String, trim: true, default: "" },
    specifications: [
      {
        label: { type: String, trim: true },
        value: { type: String, trim: true },
      },
    ],
    highlights: [{ type: String, trim: true }],
  },
  { timestamps: true }
);
const reviewSchema = new mongoose.Schema(
  {
    product: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Product",
      required: true,
      index: true,
    },
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    order: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Order",
      required: true,
    },
    rating: {
      type: Number,
      required: true,
      min: 1,
      max: 5,
    },
    review: {
      type: String,
      required: true,
      trim: true,
      maxlength: 1000,
    },
    verifiedPurchase: {
      type: Boolean,
      default: true,
    },
  },
  { timestamps: true }
);

const orderSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
      index: true,
    },
    orderNumber: {
      type: String,
      required: true,
      unique: true,
      index: true,
    },
    customer: {
      name: { type: String, required: true, trim: true },
      email: { type: String, default: "", trim: true, lowercase: true },
      phone: { type: String, required: true, trim: true },
      state: { type: String, required: true, trim: true },
      address: { type: String, required: true, trim: true },
      city: { type: String, required: true, trim: true },
      pincode: { type: String, required: true, trim: true },
      // Instagram handle (no @, no URL) copied from the customer's profile so
      // an order can be traced back to the right Instagram account.
      instagram: { type: String, default: "", trim: true },
    },
    items: [
      {
        product: {
          type: mongoose.Schema.Types.ObjectId,
          ref: "Product",
          required: true,
        },
        brand: { type: String, default: "" },
        title: { type: String, required: true },
        images: [
  {
    type: String,
  },
],
        price: { type: Number, required: true, min: 0 },
        quantity: { type: Number, required: true, min: 1 },
        subtotal: { type: Number, required: true, min: 0 },
        freeGift: { type: Boolean, default: false },
        freeDelivery: { type: Boolean, default: false },
      },
    ],
    deliveryFee: { type: Number, default: 0, min: 0 },
    couponCode: {
      type: String,
      default: "",
      trim: true,
      uppercase: true,
    },
    discountAmount: { type: Number, default: 0, min: 0 },
    totalAmount: {
  type: Number,
  required: true,
  min: 0,
},
  
    // What the courier actually charged for this order. The admin can set it
    // from the Orders tab when delivery rates fluctuate; profit uses it
    // instead of the delivery fee charged to the customer. null = use that
    // customer-facing fee.
    deliveryCost: { type: Number, default: null, min: 0 },

    deliveryType: {
      type: String,
      enum: ["local", "courier"],
      default: "courier",
    },
    paymentMethod: {
      type: String,
      enum: ["cod", "razorpay"],
      default: "cod",
    },
    paymentStatus: {
      type: String,
      enum: [
  "pending",
  "partially_paid",
  "paid",
  "failed",
  "refunded",
],
      default: "pending",
    },
    deliveryChargePaid: {
  type: Boolean,
  default: false,
},

deliveryChargeAmount: {
  type: Number,
  default: 0,
},

codAmount: {
  type: Number,
  default: 0,
},

// Store-credit the customer spent on this order (already subtracted out
// of codAmount above) and the referral bonus this order triggered, if the
// coupon used was assigned to another customer.
walletUsed: {
  type: Number,
  default: 0,
},
referralOwnerEmail: {
  type: String,
  default: "",
  trim: true,
  lowercase: true,
},
referralBonus: {
  type: Number,
  default: 0,
},

// Whether the coupon cashback (discountAmount) for this order has already
// been credited to the buyer's wallet — set true once, on delivery, so a
// status toggle (delivered → shipped → delivered again) can never credit it
// twice. Cleared back to false if a later-approved return claws it back.
cashbackCredited: {
  type: Boolean,
  default: false,
},

// ===== Personal referral program snapshot (see User.referredBy above) —
// taken at the moment this order was placed, so it never changes even if
// the buyer's account later links to a different code. Only the code owner
// is ever credited (see creditReferralBonus) — the buyer earns nothing from
// this link itself.
referralCodeUsed: { type: String, default: "", trim: true, uppercase: true },
referralOwnerUser: {
  type: mongoose.Schema.Types.ObjectId,
  ref: "User",
  default: null,
},
// A share of this order's subtotal (excluding delivery/COD fee) — credited
// to the code owner once the order is delivered.
referralShareAmount: { type: Number, default: 0, min: 0 },
referralOwnerCredited: { type: Boolean, default: false },

    razorpayOrderId: {
      type: String,
      default: "",
      trim: true,
      index: true,
    },
    razorpayPaymentId: {
      type: String,
      default: "",
      trim: true,
      index: true,
    },
    razorpaySignature: {
      type: String,
      default: "",
      trim: true,
    },
    paymentCapturedAt: {
      type: Date,
      default: null,
    },
    orderStatus: {
      type: String,
      enum: orderStatuses,
      default: "placed",
    },
    // Timestamped history of every status change (newest last) — powers the
    // customer's order status timeline.
    statusHistory: [
      {
        status: { type: String, enum: orderStatuses },
        at: { type: Date, default: Date.now },
        note: { type: String, default: "", trim: true },
      },
    ],
    adminNote: { type: String, default: "", trim: true },
    returnReason: { type: String, default: "", trim: true },
    stockRestored: { type: Boolean, default: false },
    cancelledAt: { type: Date, default: null },
    // Admin-pasted tracking URL so customers can track their shipment.
    trackingLink: { type: String, default: "", trim: true },
    // Courier + AWB power the live tracking timeline on the storefront, so the
    // customer sees every scan on our own page instead of leaving the site.
    courier: {
      type: String,
      enum: ["", "delhivery", "bluedart", "other"],
      default: "",
      set: (value) => String(value || "").trim().toLowerCase(),
    },
    awb: {
      type: String,
      default: "",
      trim: true,
      set: (value) => String(value || "").trim().toUpperCase(),
    },
    // Auto-refund tracking fields (populated when Razorpay refund is initiated).
    refundId: { type: String, default: "", trim: true },
    refundedAt: { type: Date, default: null },
    // Meta Conversions API deduplication & crash-recovery fields.
    metaPurchaseEligibleAt: { type: Date, default: null },
    metaPurchaseEventId: { type: String, default: "", trim: true },
    metaPurchaseClaimedAt: { type: Date, default: null },
    metaPurchaseSentAt: { type: Date, default: null },
    metaPurchaseAttempts: { type: Number, default: 0 },
    metaPurchaseLastError: { type: String, default: "", trim: true },
  },
  { timestamps: true }
);

// Seed the status timeline for brand-new orders (Placed at creation time).
// NOTE: Mongoose 9 passes `next` as an object, so use the async-hook style.
orderSchema.pre("save", async function () {
  if (!this.statusHistory || this.statusHistory.length === 0) {
    this.statusHistory = [
      { status: this.orderStatus || "placed", at: new Date() },
    ];
  }
});

const paymentSessionSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
      index: true,
    },
    orderNumber: {
      type: String,
      required: true,
      unique: true,
      index: true,
    },
    customer: {
      name: { type: String, required: true, trim: true },
      email: { type: String, default: "", trim: true, lowercase: true },
      phone: { type: String, required: true, trim: true },
      state: { type: String, required: true, trim: true },
      address: { type: String, required: true, trim: true },
      city: { type: String, required: true, trim: true },
      pincode: { type: String, required: true, trim: true },
      // Instagram handle (no @, no URL) copied from the customer's profile so
      // an order can be traced back to the right Instagram account.
      instagram: { type: String, default: "", trim: true },
    },
    items: [
      {
        product: {
          type: mongoose.Schema.Types.ObjectId,
          ref: "Product",
          required: true,
        },
        brand: { type: String, default: "" },
        title: { type: String, required: true },
        images: [
  {
    type: String,
  },
],
        price: { type: Number, required: true, min: 0 },
        quantity: { type: Number, required: true, min: 1 },
        subtotal: { type: Number, required: true, min: 0 },
        freeGift: { type: Boolean, default: false },
        freeDelivery: { type: Boolean, default: false },
      },
    ],
    deliveryFee: { type: Number, default: 0, min: 0 },
    couponCode: {
      type: String,
      default: "",
      trim: true,
      uppercase: true,
    },
    discountAmount: { type: Number, default: 0, min: 0 },
    totalAmount: { type: Number, required: true, min: 0 },

payableNow: {
  type: Number,
  required: true,
  min: 0,
},

codAmount: {
  type: Number,
  default: 0,
},

walletUsed: {
  type: Number,
  default: 0,
},
referralOwnerEmail: {
  type: String,
  default: "",
  trim: true,
  lowercase: true,
},
referralBonus: {
  type: Number,
  default: 0,
},

// Personal referral program snapshot — carried through to the Order once
// payment is verified (see buildOnlinePaymentQuote).
referralCodeUsed: { type: String, default: "", trim: true, uppercase: true },
referralOwnerUser: {
  type: mongoose.Schema.Types.ObjectId,
  ref: "User",
  default: null,
},
referralShareAmount: { type: Number, default: 0, min: 0 },

paymentMethod: {
  type: String,
  enum: ["cod", "razorpay"],
  default: "razorpay",
},

amountInPaise: { type: Number, required: true, min: 1 },
    deliveryType: {
      type: String,
      enum: ["local", "courier"],
      required: true,
    },
    razorpayOrderId: {
      type: String,
      required: true,
      unique: true,
      index: true,
    },
    razorpayPaymentId: {
      type: String,
      default: "",
      trim: true,
      index: true,
    },
    status: {
      type: String,
      enum: ["created", "paid", "refund_pending", "refunded", "failed"],
      default: "created",
      index: true,
    },
    order: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Order",
      default: null,
    },
    refundId: {
      type: String,
      default: "",
      trim: true,
    },
    // Last time the recovery sweep asked Razorpay about this session. Keeps an
    // abandoned checkout from being re-checked on every sweep.
    paymentReconciledAt: {
      type: Date,
      default: null,
      index: true,
    },
    metaTracking: {
      fbp: { type: String, default: "", trim: true },
      fbc: { type: String, default: "", trim: true },
      eventSourceUrl: { type: String, default: "", trim: true },
      clientIpAddress: { type: String, default: "", trim: true },
      clientUserAgent: { type: String, default: "", trim: true },
    },
    expiresAt: {
      type: Date,
      required: true,
      index: { expireAfterSeconds: 0 },
    },
  },
  { timestamps: true }
);

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true, maxlength: 80 },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
      index: true,
    },
    passwordHash: { type: String, required: true, select: false },
    loginOtpEnabled: { type: Boolean, default: false },
    resetOTP: { type: String, default: "" },
    otpExpiry: { type: Date, default: null },
    phone: { type: String, default: "", trim: true },
    address: { type: String, default: "", trim: true },
    state: { type: String, default: "Uttar Pradesh", trim: true },
    city: { type: String, default: "Kanpur", trim: true },
    pincode: { type: String, default: "", trim: true },
    pendingEmail: {
      type: String,
      default: "",
      trim: true,
      lowercase: true,
    },
    pendingPhone: { type: String, default: "", trim: true },
    changeOTP: { type: String, default: "" },
    addresses: [
      {
        name: { type: String, default: "", trim: true },
        phone: { type: String, default: "", trim: true },
        address: { type: String, default: "", trim: true },
        state: { type: String, default: "", trim: true },
        city: { type: String, default: "", trim: true },
        pincode: { type: String, default: "", trim: true },
        isDefault: { type: Boolean, default: false },
      },
    ],
    // Store-credit balance the admin can top up from the admin panel, and
    // that this customer can spend against the "pay at delivery" portion of
    // a COD order. A referral bonus (someone used a coupon assigned to this
    // user) lands here too, but only once the admin approves it — see
    // WalletTransaction below.
    walletBalance: { type: Number, default: 0, min: 0 },

    // ===== Personal referral program (separate from the per-coupon referral
    // bonus above, and from the checkout "coupon code" box, which is a
    // completely different feature) — every customer gets their own
    // permanent code (e.g. "MAHI50") they can share. A friend applies that
    // code ONCE, either at signup or later from their profile — this
    // permanently links their account (`referredBy`/`referredByCode` below)
    // to the code owner. Once linked, EVERY order that account places
    // automatically earns the code OWNER a share of that order's subtotal
    // (excluding delivery fee) as wallet cashback once it's delivered — no
    // checkout action needed, see creditReferralBonus. The linked buyer does
    // NOT automatically get anything from this link; they only earn cashback
    // by applying an actual coupon code at checkout (the ordinary, unrelated
    // coupon-cashback system below). Unrelated to `referralOwnerEmail`/
    // `referralBonus` on Order, which is the older, admin-approved,
    // per-coupon referral bonus and keeps working exactly as before.
    // No `default` here on purpose — with a sparse unique index, leaving
    // this genuinely unset (undefined) for accounts that don't have one yet
    // keeps them excluded from the index. A `default: ""` would make every
    // such account's field resolve to the same "" value and collide on the
    // unique constraint the moment any of them got saved.
    referralCode: {
      type: String,
      trim: true,
      uppercase: true,
      unique: true,
      sparse: true,
    },
    // The friend's referral code this account is permanently linked to, once
    // applied (profile or signup). Null/unset until then, and can only be
    // set once by the user (admin can still override from the admin panel).
    referredBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
    },
    referredByCode: { type: String, default: "", trim: true, uppercase: true },

    // Instagram handle (stored without @ and without the profile URL) so the
    // customer can be found when an order/query comes in from Instagram.
    // The customer can add it from their profile, and the admin can paste it
    // in from the admin panel when they don't.
    instagram: { type: String, default: "", trim: true },
  },
  { timestamps: true }
);

// A ledger entry for every change to a customer's wallet: an admin manual
// top-up/deduction (always "approved" the moment it's created — the admin
// action IS the approval), or a referral bonus from someone using this
// user's assigned coupon (created "pending" and only credited to
// walletBalance once the admin approves it from the Wallet tab). Keeping
// this as its own collection, instead of just incrementing walletBalance
// directly, gives the admin a reviewable queue plus a per-customer history
// that always shows which order (if any) and amount each change came from.
const walletTransactionSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    type: {
      type: String,
      enum: ["referral", "admin", "cashback", "spend"],
      required: true,
    },
    status: {
      type: String,
      enum: ["pending", "approved", "rejected"],
      default: "approved",
      index: true,
    },
    amount: { type: Number, required: true },
    order: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Order",
      default: null,
    },
    orderNumber: { type: String, default: "", trim: true },
    orderAmount: { type: Number, default: 0 },
    buyerName: { type: String, default: "", trim: true },
    couponCode: { type: String, default: "", trim: true },
    note: { type: String, default: "", trim: true },
    approvedAt: { type: Date, default: null },
  },
  { timestamps: true }
);

const Product = mongoose.model("Product", productSchema);
const Coupon = mongoose.model("Coupon", couponSchema);
const Banner = mongoose.model("Banner", bannerSchema);
const Review = mongoose.model("Review", reviewSchema);
const Order = mongoose.model("Order", orderSchema);
const PaymentSession = mongoose.model(
  "PaymentSession",
  paymentSessionSchema
);
const User = mongoose.model("User", userSchema);

const LoginOtp = mongoose.model("LoginOtp", new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  digest: { type: String, required: true, select: false },
  expiresAt: { type: Date, required: true, index: { expires: 0 } },
  resendAt: { type: Date, required: true },
  attempts: { type: Number, default: 0 },
  consumed: { type: Boolean, default: false },
}));

const WalletTransaction = mongoose.model(
  "WalletTransaction",
  walletTransactionSchema
);

// Store-wide settings the admin can change without a deploy, kept in a single
// document (key: "store"). The delivery charge lives here so online checkout,
// the COD prepayment and admin-created orders all read one number instead of
// each hardcoding it.
const STORE_SETTINGS_KEY = "store";
const DEFAULT_DELIVERY_FEE = 59;
// Orders at or above this paid subtotal ship free. (Cash on Delivery has its
// own lower ₹499 cutoff below — that is a payment rule, not a delivery one.)
const FREE_DELIVERY_THRESHOLD = 999;

const storeSettingsSchema = new mongoose.Schema(
  {
    key: { type: String, required: true, unique: true },
    deliveryFee: {
      type: Number,
      default: DEFAULT_DELIVERY_FEE,
      min: 0,
      max: 1000,
    },
    // The admin's "free delivery" switch. When on, every order ships free —
    // including Cash on Delivery, where €0 payable online is handled by
    // creating the order directly instead of opening Razorpay.
    freeDelivery: {
      type: Boolean,
      default: false,
    },
    // What the courier company charges the store per delivered order. Profit
    // subtracts this (times the number of delivered orders), not the delivery
    // fee customers pay. An order-level override still wins — see Order.deliveryCost.
    courierCostPerOrder: {
      type: Number,
      default: DEFAULT_DELIVERY_FEE,
      min: 0,
      max: 1000,
    },
  },
  { timestamps: true }
);

const StoreSettings = mongoose.model("StoreSettings", storeSettingsSchema);

// Manual book-keeping entries the admin adds from the Sales tab: offline
// sales (money in) and extra expenses (money out). Not tied to any order.
const salesEntrySchema = new mongoose.Schema(
  {
    type: { type: String, enum: ["income", "expense"], required: true },
    amount: { type: Number, required: true, min: 1 },
    note: { type: String, default: "", trim: true },
    date: { type: Date, default: Date.now },
  },
  { timestamps: true }
);

const SalesEntry = mongoose.model("SalesEntry", salesEntrySchema);

// ===================== DROPSHIP PRODUCTS =====================
// Kept in its OWN collection on purpose: the existing Product schema, product
// listing and checkout flow are not modified at all. A dropship product is a
// normal Product document (so the storefront, cart and orders work as usual)
// plus one of these records holding its marketplace source + sync state.
const dropshipProductSchema = new mongoose.Schema(
  {
    product: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Product",
      required: true,
      unique: true,
      index: true,
    },
    // Marks this catalog entry as dropshipped, as opposed to a regular one.
    isDropship: { type: Boolean, default: true },
    title: { type: String, default: "", trim: true },
    platform: {
      type: String,
      enum: DROPSHIP_PLATFORMS,
      required: true,
    },
    sourceUrl: { type: String, required: true, trim: true },
    multiplier: { type: Number, default: 2, min: 1, max: 10 },
    // Margin rule applied on top of the live source price. `percentage` is the
    // default (100% = the old 2x), `flat` adds a fixed rupee amount.
    marginType: {
      type: String,
      enum: ["percentage", "flat"],
      default: "percentage",
    },
    marginValue: { type: Number, default: 100, min: 0 },
    // Last successfully fetched source price (never overwritten by a failure).
    sourcePrice: { type: Number, default: 0, min: 0 },
    sellingPrice: { type: Number, default: 0, min: 0 },
    inStock: { type: Boolean, default: true },
    // Stock the catalog entry should return to when the source is back in stock.
    stockWhenAvailable: { type: Number, default: 20, min: 1 },
    active: { type: Boolean, default: true },
    lastCheckedAt: { type: Date, default: null },
    lastSyncedAt: { type: Date, default: null },
    lastSyncStatus: { type: String, enum: ["ok", "failed", ""], default: "" },
    lastSyncError: { type: String, default: "" },
  },
  { timestamps: true }
);

const DropshipProduct = mongoose.model(
  "DropshipProduct",
  dropshipProductSchema
);

const dropshipSync = createDropshipSyncService({
  Product,
  DropshipProduct,
});

const getStoreSettings = async () => {
  let record = null;

  try {
    record = await StoreSettings.findOne({ key: STORE_SETTINGS_KEY }).lean();
  } catch (error) {
    // A settings read must never break checkout — fall back to the default.
    console.error("Store settings could not be read:", error.message);
  }

  const savedFee = Number(record?.deliveryFee);
  const savedCourierCost = Number(record?.courierCostPerOrder);
  // Either the explicit switch, or a stored ₹0, means free delivery. Neither
  // may silently fall back to the ₹59 default.
  const freeDelivery = record?.freeDelivery === true || savedFee === 0;

  return {
    deliveryFee: freeDelivery
      ? 0
      : Number.isFinite(savedFee) && savedFee > 0
        ? savedFee
        : DEFAULT_DELIVERY_FEE,
    freeDelivery,
    courierCostPerOrder:
      Number.isFinite(savedCourierCost) && savedCourierCost >= 0
        ? savedCourierCost
        : DEFAULT_DELIVERY_FEE,
    freeDeliveryThreshold: FREE_DELIVERY_THRESHOLD,
  };
};

// Delivery is charged at the admin-set flat rate until the cart reaches the
// free-delivery threshold; products the admin marked "free delivery" also
// waive it, and a mixed cart is waived once every paid item ships free. Free
// gifts never affect this.
const deliveryFeeFor = async (items = []) => {
  const { deliveryFee, freeDelivery, freeDeliveryThreshold } =
    await getStoreSettings();

  const paidItems = Array.isArray(items)
    ? items.filter((item) => !item.freeGift)
    : [];

  if (freeDelivery) return 0;

  const paidSubtotal = paidItems.reduce(
    (sum, item) => sum + Number(item.subtotal || 0),
    0
  );

  if (paidSubtotal > 0 && paidSubtotal >= freeDeliveryThreshold) return 0;

  if (
    paidItems.length > 0 &&
    paidItems.every((item) => item.freeDelivery === true)
  ) {
    return 0;
  }

  return roundMoney(deliveryFee);
};

// Builds this user's permanent personal referral code from their first
// name (e.g. "Mahi Sharma" -> "MAHI50"), falling back to the email's local
// part if the name is unusable. Appends an incrementing number instead of
// "50" if that exact code is already taken by someone else.
async function generateReferralCode(user) {
  const rawBase =
    String(user?.name || "").trim().split(/\s+/)[0] ||
    String(user?.email || "").split("@")[0] ||
    "USER";
  const base = rawBase.replace(/[^a-zA-Z]/g, "").toUpperCase() || "USER";

  let suffix = 50;
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const candidate = `${base}${suffix}`;
    const clash = await User.findOne({
      referralCode: candidate,
      _id: { $ne: user?._id },
    });
    if (!clash) return candidate;
    suffix += 1;
  }
  // Extremely unlikely fallback — guarantees uniqueness either way.
  return `${base}${Date.now().toString().slice(-6)}`;
}

// "someone@gmail.com" -> "***@gmail.com" — used so a referral-code owner's
// wallet transaction shows who used their code without exposing the full
// email address.
function maskEmail(email) {
  const str = String(email || "");
  const at = str.indexOf("@");
  return at === -1 ? "***" : "***" + str.slice(at);
}

const categorySchema = new mongoose.Schema(
  {
    name: { type: String, required: true, unique: true, trim: true },
    emoji: { type: String, default: "✨" },
    color: { type: String, default: "#f5f5f5" },
  },
  { timestamps: true }
);

const Category = mongoose.model("Category", categorySchema);

// Categories API — stored server-side so every browser/device sees the same list.
app.get("/api/categories", async (req, res) => {
  try {
    const list = await Category.find().sort({ createdAt: 1 }).lean();
    // Categories change very rarely — cache for 10 minutes.
    res.set("Cache-Control", "public, max-age=600, stale-while-revalidate=3600");
    res.json({ success: true, categories: list });
  } catch (error) {
    res.status(500).json({ success: false, message: "Could not load categories" });
  }
});

// `requireAdmin` is declared further down: resolve it per request so the route
// registration doesn't touch it in the temporal dead zone at startup.
const adminOnly = (req, res, next) => requireAdmin(req, res, next);

app.post("/api/categories", adminOnly, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();

    if (!name) {
      return res.status(400).json({ success: false, message: "Category name is required" });
    }

    const existing = (await Category.find({}).select("name")).find(
      (c) => c.name.toLowerCase() === name.toLowerCase()
    );

    if (existing) {
      return res
        .status(409)
        .json({ success: false, message: `Category "${name}" already exists` });
    }

    const category = await Category.create({
      name,
      emoji: String(req.body.emoji || "✨").trim() || "✨",
      color: String(req.body.color || "#f5f5f5").trim() || "#f5f5f5",
    });

    res.json({ success: true, category });
  } catch (error) {
    res.status(500).json({ success: false, message: "Could not add category" });
  }
});

app.delete("/api/categories/:name", adminOnly, async (req, res) => {
  try {
    const name = String(req.params.name || "").trim();

    // Try exact match first, then case-insensitive fallback.
    let result = await Category.deleteOne({ name });

    if (!result.deletedCount) {
      result = await Category.deleteOne({
        name: { $regex: new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, "i") },
      });
    }

    if (!result.deletedCount) {
      return res.status(404).json({ success: false, message: "Category not found" });
    }

    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ success: false, message: "Could not remove category" });
  }
});



const readBearerToken = (req) =>
  req.headers.authorization?.startsWith("Bearer ")
    ? req.headers.authorization.slice(7)
    : "";

// The customer session lives in an httpOnly cookie, so page JavaScript (and any
// XSS payload injected into it) cannot read the token. The Bearer path stays
// for API clients and for the same tab right after login.
const USER_SESSION_COOKIE = "dealroot_session";
const USER_SESSION_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const cookieIsSecure = String(clientUrl).startsWith("https");

const parseCookies = (req) => {
  const header = String(req.headers.cookie || "");
  const jar = {};

  header.split(";").forEach((part) => {
    const separator = part.indexOf("=");
    if (separator < 1) return;

    const key = part.slice(0, separator).trim();
    try {
      jar[key] = decodeURIComponent(part.slice(separator + 1).trim());
    } catch {
      jar[key] = part.slice(separator + 1).trim();
    }
  });

  return jar;
};

// Cookie first: it is the session the browser actually owns, so a stale Bearer
// value left over in page state can never override it.
const readUserToken = (req) =>
  parseCookies(req)[USER_SESSION_COOKIE] || readBearerToken(req);

const setUserSessionCookie = (res, token) =>
  res.cookie(USER_SESSION_COOKIE, token, {
    httpOnly: true,
    secure: cookieIsSecure,
    sameSite: "lax",
    path: "/",
    maxAge: USER_SESSION_MAX_AGE_MS,
  });

const clearUserSessionCookie = (res) =>
  res.clearCookie(USER_SESSION_COOKIE, {
    httpOnly: true,
    secure: cookieIsSecure,
    sameSite: "lax",
    path: "/",
  });

const publicUser = (user) => ({
  id: user._id,
  name: user.name,
  email: user.email,
phone: user.phone,
address: user.address,
state: user.state,
city: user.city,
  pincode: user.pincode,
  addresses: user.addresses || [],
  walletBalance: user.walletBalance || 0,
  referralCode: user.referralCode || "",
  referredByCode: user.referredByCode || "",
  instagram: user.instagram || "",
});

// Customer-facing order shape. The order document also holds internal
// bookkeeping — courier cost (our margin), referral payout wiring, Razorpay
// ids/signature and Meta dedupe state — none of which a customer may read.
const ORDER_PRIVATE_FIELDS = [
  "user",
  "deliveryCost",
  "razorpayOrderId",
  "razorpayPaymentId",
  "razorpaySignature",
  "refundId",
  "referralOwnerUser",
  "referralOwnerEmail",
  "referralShareAmount",
  "referralBonus",
  "referralOwnerCredited",
  "cashbackCredited",
  "stockRestored",
  "metaPurchaseEligibleAt",
  "metaPurchaseEventId",
  "metaPurchaseClaimedAt",
  "metaPurchaseSentAt",
  "metaPurchaseAttempts",
  "metaPurchaseLastError",
];

const publicOrder = (order) => {
  const doc =
    order && typeof order.toObject === "function"
      ? order.toObject()
      : { ...(order || {}) };

  ORDER_PRIVATE_FIELDS.forEach((key) => delete doc[key]);

  return doc;
};

// Instagram is stored as a plain handle (no @, no URL) so the storefront and
// the admin panel can always build https://instagram.com/<handle> from it.
// Accepts "@name", "name" or a full profile URL pasted from the app.
const normalizeInstagram = (value) => {
  let raw = String(value || "").trim();
  if (!raw) return "";

  raw = raw.replace(/^(https?:\/\/)?(www\.)?instagram\.com\//i, "");
  raw = raw.split(/[?#]/)[0];
  raw = raw.replace(/^@+/, "").replace(/\/+$/, "").trim();

  return raw.slice(0, 60);
};

const isValidInstagramHandle = (handle) =>
  !handle || /^[a-zA-Z0-9._]{1,30}$/.test(handle);

const requireAdmin = (req, res, next) => {
  const token = readBearerToken(req);

  try {
    const payload = jwt.verify(token, jwtSecret);

    if (payload.role !== "admin") {
      throw new Error("Invalid role");
    }

    req.admin = payload;
    next();
  } catch {
    res.status(401).json({
      success: false,
      message: "Please log in as an admin.",
    });
  }
};

const requireUser = (req, res, next) => {
  try {
    const payload = jwt.verify(readUserToken(req), jwtSecret);

    if (payload.role !== "user" || !payload.userId) {
      throw new Error("Invalid role");
    }

    req.user = payload;
    next();
  } catch {
    res.status(401).json({
      success: false,
      message: "Please log in to your customer account.",
    });
  }
};

const optionalUser = (req, _res, next) => {
  const token = readUserToken(req);

  if (token) {
    try {
      const payload = jwt.verify(token, jwtSecret);
      if (payload.role === "user" && payload.userId) req.user = payload;
    } catch {
      req.user = null;
    }
  }

  next();
};

const sanitizeMarketplaceLinks = (links) => {
  if (!Array.isArray(links)) return [];

  return links
    .map((link) => ({
      platform: String(link?.platform || "").trim(),
      url: String(link?.url || "").trim(),
    }))
    .filter(({ platform, url }) => platform && /^https:\/\//i.test(url))
    .slice(0, 3);
};

const validateProduct = ({
  brand,
  title,
  category,
  price,
  mrp,
  dealType = "none",
}) => {
  const normalizedDealType = String(dealType);
  const effectivePrice =
    normalizedDealType === "none" ? Number(price) : Number(normalizedDealType);

  if (!brand || !title || !category || price === "" || mrp === "") {
    return "Brand, title, category, price and MRP are required";
  }

  if (!category || String(category).trim().length > 60) {
    return "Please choose a valid category";
  }

  if (!allowedDealTypes.includes(normalizedDealType)) {
    return "Please choose a valid deal section";
  }

  if (
    !Number.isFinite(effectivePrice) ||
    !Number.isFinite(Number(mrp)) ||
    effectivePrice < 0 ||
    Number(mrp) < 0
  ) {
    return "Price and MRP must be valid positive numbers";
  }

  if (Number(mrp) < effectivePrice) {
    return "MRP cannot be lower than selling price";
  }

  return null;
};

const productPayload = (body) => {
  const dealType = allowedDealTypes.includes(String(body.dealType))
    ? String(body.dealType)
    : "none";

  return {
    ...body,
    dealType,
    price: dealType === "none" ? Number(body.price) : Number(dealType),
    mrp: Number(body.mrp),
    rating: Number(body.rating || 0),
    reviews: Number(body.reviews || 0),
    stock: Number(body.stock || 0),

    images: Array.isArray(body.images)
      ? body.images
          .map((img) => String(img).trim())
          .filter(Boolean)
      : [],

    isFeatured: Boolean(body.isFeatured),
    freeDelivery: Boolean(body.freeDelivery),
    marketplaceLinks: sanitizeMarketplaceLinks(body.marketplaceLinks),
    buyLink: String(body.buyLink || "").trim(),
    buyLinkLabel: String(body.buyLinkLabel || "").trim(),
    buyLinkTerms: String(body.buyLinkTerms || "").trim(),

    specifications: Array.isArray(body.specifications)
      ? body.specifications
          .map((spec) => ({
            label: String(spec?.label || "").trim(),
            value: String(spec?.value || "").trim(),
          }))
          .filter((spec) => spec.label && spec.value)
          .slice(0, 30)
      : [],

    highlights: Array.isArray(body.highlights)
      ? body.highlights
          .map((item) => String(item || "").trim())
          .filter(Boolean)
          .slice(0, 15)
      : [],
  };
};

const createOrderNumber = () =>
  `DR-${Date.now()}-${crypto.randomInt(1000, 10000)}`;

const getRazorpay = () => {
  if (!razorpay) {
    const error = new Error(
      "Online payment is not configured. Please choose Cash on Delivery."
    );
    error.statusCode = 503;
    throw error;
  }

  return razorpay;
};

const cleanDeliveryCustomer = (customer) => ({
  name: String(customer?.name || "").trim(),
  email: String(customer?.email || "").trim().toLowerCase(),
  phone: String(customer?.phone || "").replace(/\D/g, ""),
  state: String(customer?.state || "").trim(),
  address: String(customer?.address || "").trim(),
  city: String(customer?.city || "").trim(),
  pincode: String(customer?.pincode || "").replace(/\D/g, ""),
});

const validateDeliveryCustomer = (customer) => {
  if (
  !customer.name ||
  !customer.state ||
  !customer.address ||
  !customer.city ||
  customer.phone.length !== 10 ||
  customer.pincode.length !== 6
)
  {
    throw new Error("Please enter valid delivery details");
  }
};

const normaliseCouponCode = (couponCode) =>
  String(couponCode || "").trim().toUpperCase();

// Cashback that needs no coupon: carts from ₹500 up earn 5% of the subtotal
// via calculateAutoCashback(), credited to the wallet after delivery.

// Personal-referral program: the code OWNER earns this share of every
// delivered order's subtotal (excluding delivery/COD fee) as wallet cashback.
// The linked buyer earns nothing from this link — only from actual coupons.
const REFERRAL_SHARE_PERCENT = 10;

const roundMoney = (amount) =>
  Math.round((Number(amount) + Number.EPSILON) * 100) / 100;

// Shared coupon validation + discount + referral-bonus resolution, used by
// every path that turns a cart into an order (online checkout below, and the
// admin's manual "create order for a customer" endpoint). Keeping this in
// one place is what stops a coupon from validating one way in one place and
// differently in another — that exact mismatch is what caused the earlier
// "Coupon applied!" then "Invalid coupon code at payment" bug.
// NOTE: this is coupon-codes only. The personal referral program (permanent
// account link, applied once from the profile/signup) is a completely
// separate feature — see User.referredBy and creditReferralBonus — and is
// never resolved through a code typed at checkout.
// "prepaid" covers every way a customer can pay up-front (razorpay, or an
// order the admin recorded as already-paid).
const paymentModeForMethod = (paymentMethod) =>
  String(paymentMethod || "").toLowerCase() === "cod" ? "cod" : "prepaid";

// A coupon is usable on a payment method only when that method's mode is in
// the coupon's paymentModes. Coupons without the field (created before this
// existed) or with both modes behave exactly as before — no restriction.
const couponAllowedPaymentModes = (coupon) => {
  const configured = Array.isArray(coupon?.paymentModes)
    ? coupon.paymentModes.map((mode) => String(mode).toLowerCase())
    : [];

  const modes = ["cod", "prepaid"].filter((mode) =>
    configured.includes(mode)
  );

  return modes.length ? modes : ["cod", "prepaid"];
};

// How many times this customer (matched by the email on their order) has
// already used the coupon.
const couponUsageForEmail = (couponRecord, email) => {
  const normalized = String(email || "").trim().toLowerCase();
  if (!normalized) return 0;

  const entry = (couponRecord.perUserUsage || []).find(
    (usage) => usage.email === normalized
  );

  return entry ? entry.count : 0;
};

const resolveCouponForOrder = async (
  couponCode,
  subtotal,
  paymentMethod = "razorpay",
  customerEmail = ""
) => {
  const normalizedCoupon = normaliseCouponCode(couponCode);

  let discountAmount = 0;
  // If the coupon used is one the admin assigned to a specific customer,
  // that customer's wallet gets `referralBonus` credited once this order is
  // actually placed — the caller decides what to do with these.
  let referralOwnerEmail = "";
  let referralBonus = 0;

  if (normalizedCoupon === "WELCOME10") {
    if (subtotal <= 499) {
      throw new Error(
        "WELCOME10 applies only when the cart subtotal is above ₹499"
      );
    }

    discountAmount = Math.round(subtotal * 0.1);
  } else if (normalizedCoupon) {
    const couponRecord = await Coupon.findOne({
      code: normalizedCoupon,
      active: true,
    });

    if (!couponRecord) {
      throw new Error("Invalid coupon code");
    }

    if (
      couponRecord.expiryDate &&
      new Date(couponRecord.expiryDate) < new Date()
    ) {
      throw new Error("Coupon expired");
    }

    if (subtotal < couponRecord.minimumOrder) {
      throw new Error(
        `Minimum order ₹${couponRecord.minimumOrder} for this coupon`
      );
    }

    const paymentMode = paymentModeForMethod(paymentMethod);
    if (!couponAllowedPaymentModes(couponRecord).includes(paymentMode)) {
      throw new Error(
        paymentMode === "cod"
          ? "This coupon cannot be used on Cash on Delivery orders — please choose online payment"
          : "This coupon can only be used on Cash on Delivery orders"
      );
    }

    if (couponRecord.discountType === "percentage") {
      discountAmount = Math.round(
        (subtotal * couponRecord.discountValue) / 100
      );

      if (
        couponRecord.maximumDiscount &&
        discountAmount > couponRecord.maximumDiscount
      ) {
        discountAmount = couponRecord.maximumDiscount;
      }
    } else {
      discountAmount = couponRecord.discountValue;
    }

    if (couponRecord.assignedUserEmail && couponRecord.referralBonus > 0) {
      referralOwnerEmail = couponRecord.assignedUserEmail;
      referralBonus = couponRecord.referralBonus;
    }

    // Per-customer usage limit. usageCount (global) is only a total counter.
    if (
      couponRecord.maxUses &&
      couponUsageForEmail(couponRecord, customerEmail) >= couponRecord.maxUses
    ) {
      throw new Error(
        `You have already used this coupon the maximum ${couponRecord.maxUses} time${
          couponRecord.maxUses > 1 ? "s" : ""
        }`
      );
    }
  }

  // Without a coupon, every cart of ₹500+ still earns the automatic 5%
  // cashback. Coupon orders deliberately keep whatever the admin configured
  // for that coupon instead of stacking on top of it.
  if (!normalizedCoupon) {
    discountAmount = calculateAutoCashback(subtotal);
  }

  return {
    normalizedCoupon,
    discountAmount,
    referralOwnerEmail,
    referralBonus,
  };
};

// Free-gift offer: carts worth ₹499+ can attach one product priced up to
// ₹99 (and in stock) as a FREE gift. Shared validation for every order path.
const FREE_GIFT_MIN_SUBTOTAL = 499;

// Increment coupon usage count after a successful order placement
const incrementCouponUsage = async (couponCode, customerEmail, session) => {
  const code = normaliseCouponCode(couponCode);

  // No coupon used (or a built-in code like WELCOME10 that is not stored as a
  // Coupon document) — nothing to count.
  if (!code) return;

  const options = session ? { session } : {};

  await Coupon.updateOne({ code }, { $inc: { usageCount: 1 } }, options);

  const email = String(customerEmail || "").trim().toLowerCase();
  if (!email) return;

  const bumped = await Coupon.updateOne(
    { code, "perUserUsage.email": email },
    { $inc: { "perUserUsage.$.count": 1 } },
    options
  );

  if (!bumped.matchedCount) {
    await Coupon.updateOne(
      { code },
      { $push: { perUserUsage: { email, count: 1 } } },
      options
    );
  }
};

// Resolve a coupon code for an order, returning discount info and optionally
// incrementing the usage count. Callers that want usage tracking should
// call `await incrementCouponUsage(normalizedCoupon)` after the order is saved.
const FREE_GIFT_MAX_PRICE = 99;

const resolveFreeGift = async (giftProductId, subtotal) => {
  if (!giftProductId) return null;

  if (subtotal < FREE_GIFT_MIN_SUBTOTAL) {
    throw new Error(
      `Free gift unlocks only on orders of ₹${FREE_GIFT_MIN_SUBTOTAL} or more`
    );
  }

  if (!mongoose.Types.ObjectId.isValid(String(giftProductId))) {
    throw new Error("Invalid free gift selection");
  }

  const gift = await Product.findById(giftProductId);

  if (!gift || gift.stock < 1) {
    throw new Error("The selected free gift is out of stock");
  }

  if (gift.price > FREE_GIFT_MAX_PRICE) {
    throw new Error(
      `Only products up to ₹${FREE_GIFT_MAX_PRICE} can be taken as the free gift`
    );
  }

  return gift;
};

// Wallet balance can only be used to pay down a cart worth at least this
// much — stops someone emptying their whole wallet onto a ₹20 order.
// (Legacy constant kept for existing COD order logic that may reference it;
//  the new per-product rule below supersedes it for wallet deductions.)
const WALLET_MIN_SUBTOTAL = 100;

const buildOnlinePaymentQuote = async ({
  customer,
  items,
  couponCode,
  giftProductId = "",
  paymentMethod = "razorpay",
  userId = null,
  useWallet = false,
}) => {
  const cleanCustomer = cleanDeliveryCustomer(customer);
  validateDeliveryCustomer(cleanCustomer);

  if (!Array.isArray(items) || !items.length) {
    throw new Error("Your cart is empty");
  }

  const requestedProducts = new Map();

  for (const item of items) {
    const productId = String(item?.productId || "");
    const quantity = Number(item?.quantity);

    if (
      !mongoose.Types.ObjectId.isValid(productId) ||
      !Number.isInteger(quantity) ||
      quantity < 1
    ) {
      throw new Error("Invalid product or quantity in cart");
    }

    requestedProducts.set(
      productId,
      (requestedProducts.get(productId) || 0) + quantity
    );
  }

  const productIds = Array.from(requestedProducts.keys());
  const dropshipRecords = await DropshipProduct.find({
    product: { $in: productIds },
  })
    .select("product")
    .lean();
  const dropshipProductIdSet = new Set(
    dropshipRecords.map((r) => String(r.product))
  );

  const orderItems = [];
  let subtotal = 0;
  let nonDropshipSubtotal = 0; // wallet can only cover this portion

  for (const [productId, quantity] of requestedProducts.entries()) {
    const product = await Product.findById(productId);

    if (!product || product.stock < quantity) {
      throw new Error(
        "A product is unavailable or does not have enough stock"
      );
    }

    const lineTotal = roundMoney(product.price * quantity);
    subtotal = roundMoney(subtotal + lineTotal);

    // Check if this product is a dropship product — wallet is never applied
    // to dropship items (they are low-margin fulfilment products).
    const isDropship = dropshipProductIdSet.has(String(product._id));
    if (!isDropship) {
      nonDropshipSubtotal = roundMoney(nonDropshipSubtotal + lineTotal);
    }

    orderItems.push({
      product: product._id,
      brand: product.brand,
      title: product.title,
     images: product.images || [],
      price: product.price,
      quantity,
      subtotal: lineTotal,
      freeDelivery: Boolean(product.freeDelivery),
    });
  }

  const { normalizedCoupon, discountAmount, referralOwnerEmail, referralBonus } =
    await resolveCouponForOrder(
      couponCode,
      subtotal,
      paymentMethod,
      cleanCustomer.email
    );

  // Attach the free gift as a ₹0 line item. Stock is validated here and
  // decremented inside the payment transaction with the session items.
  const giftProduct = await resolveFreeGift(giftProductId, subtotal);

  if (giftProduct) {
    orderItems.push({
      product: giftProduct._id,
      brand: giftProduct.brand,
      title: giftProduct.title,
      images: giftProduct.images || [],
      price: 0,
      quantity: 1,
      subtotal: 0,
      freeGift: true,
    });
  }

  const deliveryFee = await deliveryFeeFor(orderItems);
  // Coupons no longer discount the order upfront — the full price is always
  // charged, and `discountAmount` (computed above) is instead credited to
  // the buyer's wallet as cashback once the order is delivered (see the
  // order-status-update handler below).
  const totalAmount = roundMoney(subtotal + deliveryFee);

  // Personal referral program — fully independent of coupon codes. If this
  // buyer's account is permanently linked to a referral-code owner
  // (User.referredBy, set once from the profile or signup), that owner
  // automatically earns 10% of this order's subtotal (not counting the
  // delivery/COD fee) as wallet cashback once it's delivered — on EVERY
  // order this account places, with no checkout action required. The buyer
  // themselves earns nothing from this link.
  let referralOwnerUser = null;
  let referralCodeUsed = "";
  let referralShareAmount = 0;

  if (userId) {
    const linkedBuyer = await User.findById(userId).select(
      "referredBy referredByCode"
    );

    if (linkedBuyer?.referredBy) {
      referralOwnerUser = linkedBuyer.referredBy;
      referralCodeUsed = linkedBuyer.referredByCode;
      referralShareAmount = roundMoney(
        (subtotal * REFERRAL_SHARE_PERCENT) / 100
      );
    }
  }

const isCod = paymentMethod === "cod";

// Cash on Delivery is only offered below the free-delivery threshold —
// enforced server-side too, not just hidden in the checkout UI.
if (isCod && subtotal >= 499) {
  throw new Error(
    "Cash on Delivery isn't available for orders of ₹499 or more. Please pay online."
  );
}

// Wallet balance is prepaid-only: applying any wallet balance immediately
// forces online/prepaid payment regardless of subtotal.
if (useWallet && isCod) {
  throw new Error(
    "Wallet balance can only be used on prepaid orders. Pay online to use it, or uncheck wallet balance to keep Cash on Delivery."
  );
}

const resolvedPaymentMethod = isCod ? "cod" : "razorpay";

let payableNow = roundMoney(
  isCod ? deliveryFee : totalAmount
);

let codAmount = roundMoney(
  isCod ? totalAmount - deliveryFee : 0
);

let walletUsed = 0;

// Wallet rules:
// 1. Only applies on prepaid (non-COD) orders.
// 2. Wallet can ONLY cover the non-dropship (high-margin) product subtotal —
//    never dropship items and never shipping charges.
// 3. No minimum order value: users can use wallet on any non-dropship subtotal > 0.
// 4. Applying wallet forces prepaid — COD is disabled (enforced above).
// 5. At least ₹1 stays payable (the shipping charge) so Razorpay always has
//    an amount to charge.
if (
  useWallet &&
  userId &&
  !isCod &&
  nonDropshipSubtotal > 0
) {
  const walletUser = await User.findById(userId).select("walletBalance");
  const availableWallet = Math.max(0, walletUser?.walletBalance || 0);

  // Cap wallet deduction at the non-dropship subtotal; shipping is ALWAYS
  // paid online (never covered by wallet).
  const maxWalletDeduction = Math.min(availableWallet, nonDropshipSubtotal);
  walletUsed = roundMoney(maxWalletDeduction);
  payableNow = roundMoney(payableNow - walletUsed);
}

// Shipping charge (deliveryFee) is always payable, so payableNow >= deliveryFee.
// Clamp to avoid floating-point artifacts going below deliveryFee.
if (!isCod) {
  payableNow = roundMoney(Math.max(deliveryFee, payableNow));
  // Recalculate walletUsed based on clamped payableNow to stay consistent.
  walletUsed = roundMoney(totalAmount - payableNow);
}

const amountInPaise = Math.round(payableNow * 100);
  // ₹0 online is valid now: with free delivery a Cash on Delivery order has
  // nothing to prepay (see createZeroPaymentOrder). The order itself must
  // still be worth something.
  if (amountInPaise < 1 && totalAmount < 1) {
    throw new Error("Order total must be greater than zero");
  }

  return {
    cleanCustomer,
    orderItems,
    subtotal,
    deliveryFee,
    couponCode: normalizedCoupon,
    discountAmount,
    totalAmount,
    amountInPaise,
    payableNow,
    codAmount,
    walletUsed,
    referralOwnerEmail,
    referralBonus,
    referralCodeUsed,
    referralOwnerUser,
    referralShareAmount,
    paymentMethod: resolvedPaymentMethod,
    deliveryType: "courier",
  };
};

// Writes the approved negative ledger entry when wallet balance is spent on an
// order. Kept under type "spend" so sales-stats never mistakes customer spend
// for admin-recovered cashback.
const recordWalletSpend = async ({ userId, order, amount, session }) => {
  const spent = roundMoney(Number(amount) || 0);
  if (!userId || !order?._id || spent <= 0) return;

  await WalletTransaction.create(
    [
      {
        user: userId,
        type: "spend",
        status: "approved",
        amount: -spent,
        order: order._id,
        orderNumber: order.orderNumber || "",
        orderAmount: order.totalAmount || 0,
        buyerName: order.customer?.name || "",
        note: "Applied at checkout",
        approvedAt: new Date(),
      },
    ],
    session ? { session } : {}
  );
};

const signaturesMatch = (received, expected) => {
  const receivedBuffer = Buffer.from(String(received || ""), "utf8");
  const expectedBuffer = Buffer.from(String(expected || ""), "utf8");

  return (
    receivedBuffer.length === expectedBuffer.length &&
    crypto.timingSafeEqual(receivedBuffer, expectedBuffer)
  );
};

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Reads the payment until Razorpay confirms the money is actually captured.
// UPI / netbanking confirmations often land a few seconds AFTER the checkout
// window closes, so a single look was rejecting perfectly good payments —
// the customer saw "failed", paid again, and the shop ended up with two
// captured payments for one order. Polling (and accepting a capture that a
// parallel request or auto-capture already did) removes that failure mode.
const getCapturedRazorpayPayment = async ({
  razorpayOrderId,
  razorpayPaymentId,
  amountInPaise,
  maxWaitMs = 20000,
}) => {
  const instance = getRazorpay();
  const startedAt = Date.now();
  let payment = await instance.payments.fetch(razorpayPaymentId);

  if (
    payment.order_id !== razorpayOrderId ||
    Number(payment.amount) !== Number(amountInPaise) ||
    String(payment.currency).toUpperCase() !== "INR"
  ) {
    const error = new Error("Payment details do not match this order");
    error.statusCode = 400;
    throw error;
  }

  while (Date.now() - startedAt < maxWaitMs) {
    if (payment.status === "captured" && payment.captured === true) {
      return payment;
    }

    if (payment.status === "authorized") {
      try {
        const captured = await instance.payments.capture(
          razorpayPaymentId,
          amountInPaise,
          "INR"
        );

        if (captured?.status === "captured" && captured.captured === true) {
          return captured;
        }
      } catch (captureError) {
        // "already captured" is a success, not a failure — the next read of
        // the payment decides, so only log the API error here.
        console.warn(
          "Razorpay capture attempt failed:",
          captureError?.error?.description || captureError.message
        );
      }
    } else if (payment.status === "failed") {
      const error = new Error(
        "The payment failed at the bank and no money was taken. Please try again."
      );
      error.statusCode = 402;
      error.code = "PAYMENT_FAILED";
      throw error;
    }

    await delay(2500);

    try {
      payment = await instance.payments.fetch(razorpayPaymentId);
    } catch (fetchError) {
      // One failed read (network blip, Razorpay 5xx) must not end the wait —
      // the payment itself may still be capturing in the background.
      console.warn(
        "Razorpay payment read failed, retrying:",
        fetchError?.error?.description || fetchError.message
      );
    }
  }

  const error = new Error(
    "Your payment is still confirming. Please do not pay again — your order will be confirmed automatically in a couple of minutes."
  );
  error.statusCode = 409;
  error.code = "PAYMENT_PENDING";
  throw error;
};

const extractSessionTracking = (paymentSessionRecord) => {
  const raw =
    paymentSessionRecord?.metaTracking &&
    typeof paymentSessionRecord.metaTracking.toObject === "function"
      ? paymentSessionRecord.metaTracking.toObject()
      : paymentSessionRecord?.metaTracking || {};
  return Object.fromEntries(
    Object.entries(raw).filter(([, value]) => Boolean(value))
  );
};

const finaliseRazorpayPayment = async ({
  paymentSessionRecord,
  payment,
  razorpaySignature = "",
  tracking = null,
  isRetry = false,
}) => {
  if (
    paymentSessionRecord.status === "paid" &&
    paymentSessionRecord.order
  ) {
    const existingOrder = await Order.findById(paymentSessionRecord.order);
    if (existingOrder && !existingOrder.metaPurchaseSentAt) {
      sendPurchaseConversionForOrder({
        order: existingOrder,
        tracking: {
          ...extractSessionTracking(paymentSessionRecord),
          ...(tracking || {}),
        },
        OrderModel: Order,
      }).catch((error) =>
        console.error("Meta CAPI Purchase recovery failed:", error.message)
      );
    }
    return existingOrder;
  }

  const databaseSession = await mongoose.startSession();
  let completedOrder = null;

  try {
    await databaseSession.withTransaction(async () => {
      const currentPaymentSession = await PaymentSession.findById(
        paymentSessionRecord._id
      ).session(databaseSession);

      if (!currentPaymentSession) {
        throw new Error("Payment session not found");
      }

      if (
        currentPaymentSession.status === "paid" &&
        currentPaymentSession.order
      ) {
        completedOrder = await Order.findById(
          currentPaymentSession.order
        ).session(databaseSession);
        return;
      }

      if (
        ["refund_pending", "refunded"].includes(
          currentPaymentSession.status
        )
      ) {
        const error = new Error(
          "This payment is already being refunded"
        );
        error.statusCode = 409;
        error.code = "PAYMENT_REFUND_IN_PROGRESS";
        throw error;
      }

      for (const item of currentPaymentSession.items) {
        const stockUpdate = await Product.updateOne(
          {
            _id: item.product,
            stock: { $gte: item.quantity },
          },
          { $inc: { stock: -item.quantity } },
          { session: databaseSession }
        );

        if (stockUpdate.modifiedCount !== 1) {
          const error = new Error(
            "A product sold out while payment was processing"
          );
          error.code = "OUT_OF_STOCK_AFTER_PAYMENT";
          throw error;
        }
      }

      // Spend the customer's wallet balance that this order quoted against.
      // Guarded update (only debits if the balance is still enough) so two
      // orders racing on the same wallet can never push it negative.
      if (currentPaymentSession.walletUsed > 0 && currentPaymentSession.user) {
        const walletDebit = await User.updateOne(
          {
            _id: currentPaymentSession.user,
            walletBalance: { $gte: currentPaymentSession.walletUsed },
          },
          { $inc: { walletBalance: -currentPaymentSession.walletUsed } },
          { session: databaseSession }
        );

        if (walletDebit.modifiedCount !== 1) {
          const error = new Error(
            "Your wallet balance changed before the order could be completed."
          );
          error.code = "OUT_OF_STOCK_AFTER_PAYMENT"; // reuses the same auto-refund path below
          throw error;
        }
      }

      [completedOrder] = await Order.create(
        [
          {
            orderNumber: currentPaymentSession.orderNumber,
            user: currentPaymentSession.user,
            customer: currentPaymentSession.customer,
            items: currentPaymentSession.items,
            deliveryFee: currentPaymentSession.deliveryFee,
            couponCode: currentPaymentSession.couponCode,
            discountAmount: currentPaymentSession.discountAmount,
            totalAmount: currentPaymentSession.totalAmount,
            deliveryType: currentPaymentSession.deliveryType,
            paymentMethod: currentPaymentSession.paymentMethod,

paymentStatus:
  currentPaymentSession.paymentMethod === "cod"
    ? "partially_paid"
    : "paid",

deliveryChargePaid:
  currentPaymentSession.paymentMethod === "cod",

deliveryChargeAmount:
  currentPaymentSession.paymentMethod === "cod"
    ? currentPaymentSession.payableNow
    : currentPaymentSession.deliveryFee,

codAmount: currentPaymentSession.codAmount,
            walletUsed: currentPaymentSession.walletUsed || 0,
            referralOwnerEmail: currentPaymentSession.referralOwnerEmail || "",
            referralBonus: currentPaymentSession.referralBonus || 0,
            referralCodeUsed: currentPaymentSession.referralCodeUsed || "",
            referralOwnerUser: currentPaymentSession.referralOwnerUser || null,
            referralShareAmount: currentPaymentSession.referralShareAmount || 0,
            razorpayOrderId: currentPaymentSession.razorpayOrderId,
            razorpayPaymentId: payment.id,
            razorpaySignature,
            paymentCapturedAt: new Date(),
            metaPurchaseEligibleAt: new Date(),
          },
        ],
        { session: databaseSession }
      );

      // Count this order against the coupon's usage limit. A counting failure
      // must never roll back an order the customer has already paid for.
      try {
        await incrementCouponUsage(
          currentPaymentSession.couponCode,
          currentPaymentSession.customer?.email,
          databaseSession
        );
      } catch (error) {
        console.error("Coupon usage increment failed:", error.message);
      }

      currentPaymentSession.status = "paid";
      currentPaymentSession.razorpayPaymentId = payment.id;
      currentPaymentSession.order = completedOrder._id;
      await currentPaymentSession.save({ session: databaseSession });

      await recordWalletSpend({
        userId: currentPaymentSession.user,
        order: completedOrder,
        amount: currentPaymentSession.walletUsed,
        session: databaseSession,
      });

      if (currentPaymentSession.user) {
        await User.findByIdAndUpdate(
          currentPaymentSession.user,
          { $set: currentPaymentSession.customer },
          { session: databaseSession, runValidators: true }
        );
      }

      // The referral bonus is NOT credited yet — it's recorded as a pending
      // wallet transaction for the admin to review and approve from the
      // Wallet tab. Nothing changes for the owner's walletBalance until then.
      if (
        currentPaymentSession.referralOwnerEmail &&
        currentPaymentSession.referralBonus > 0
      ) {
        const referralOwner = await User.findOne({
          email: currentPaymentSession.referralOwnerEmail,
        }).session(databaseSession);

        if (referralOwner) {
          await WalletTransaction.create(
            [
              {
                user: referralOwner._id,
                type: "referral",
                status: "pending",
                amount: currentPaymentSession.referralBonus,
                order: completedOrder._id,
                orderNumber: completedOrder.orderNumber,
                orderAmount: completedOrder.totalAmount,
                buyerName: completedOrder.customer?.name || "",
                couponCode: completedOrder.couponCode,
              },
            ],
            { session: databaseSession }
          );
        }
      }
    });

    // Notify the customer + store owner after a paid order is created. The
    // referral-bonus owner is emailed separately, only once the admin
    // approves the pending bonus above (see /api/admin/wallet-transactions).
    if (completedOrder) {
      sendOrderEmails(completedOrder).catch((error) =>
        console.error("Order email failed:", error.message)
      );
      sendPurchaseConversionForOrder({
        order: completedOrder,
        tracking: {
          ...extractSessionTracking(paymentSessionRecord),
          ...(tracking || {}),
        },
        OrderModel: Order,
      }).catch((error) =>
        console.error("Meta CAPI Purchase dispatch failed:", error.message)
      );
    }

    return completedOrder;
  } catch (error) {
    const completedSession = await PaymentSession.findById(
      paymentSessionRecord._id
    );

    if (completedSession?.status === "paid" && completedSession.order) {
      return Order.findById(completedSession.order);
    }

    if (error.code !== "OUT_OF_STOCK_AFTER_PAYMENT") {
      // The money IS captured at this point. Letting the request fail here is
      // what made customers pay a second time (and left the first payment
      // with no order). A transient DB/write conflict is usually gone on a
      // second attempt, so retry once before giving up.
      if (!isRetry) {
        console.warn(
          "Order creation failed after a captured payment — retrying once:",
          error.message
        );
        await delay(800);
        return finaliseRazorpayPayment({
          paymentSessionRecord,
          payment,
          razorpaySignature,
          tracking,
          isRetry: true,
        });
      }

      console.error(
        `Order creation failed twice for captured payment ${payment.id} (session ${paymentSessionRecord._id}):`,
        error.message
      );
      throw error;
    }

    const refundClaim = await PaymentSession.findOneAndUpdate(
      {
        _id: paymentSessionRecord._id,
        status: "created",
      },
      {
        $set: {
          status: "refund_pending",
          razorpayPaymentId: payment.id,
        },
      },
      { new: true }
    );

    if (refundClaim) {
      try {
        const refund = await getRazorpay().payments.refund(payment.id, {
          amount: paymentSessionRecord.amountInPaise,
          speed: "normal",
          receipt: `RF-${paymentSessionRecord.orderNumber}`,
          notes: {
            reason: "Product became unavailable during payment",
          },
        });

        await PaymentSession.findByIdAndUpdate(paymentSessionRecord._id, {
          status: "refunded",
          refundId: refund.id,
        });
      } catch (refundError) {
        console.error(
          "Automatic Razorpay refund failed:",
          refundError.message
        );
      }
    }

    const refundState = await PaymentSession.findById(
      paymentSessionRecord._id
    );
    const refundStarted = refundState?.status === "refunded";
    const refundError = new Error(
      refundStarted
        ? "A product sold out during payment. A full refund has been initiated."
        : "Payment succeeded, but the order needs manual review. Please contact DEALROOT with the payment ID."
    );
    refundError.statusCode = 409;
    refundError.code = refundStarted
      ? "PAYMENT_REFUNDED"
      : "PAYMENT_REVIEW_REQUIRED";
    throw refundError;
  } finally {
    await databaseSession.endSession();
  }
};

// Free delivery + Cash on Delivery leaves ₹0 to charge online, and Razorpay
// cannot open for ₹0. The order is created directly instead, with the same
// stock, wallet, coupon and referral handling as a paid order.
const createZeroPaymentOrder = async ({
  quote,
  orderNumber,
  userId,
  tracking = {},
}) => {
  const databaseSession = await mongoose.startSession();
  let completedOrder = null;

  try {
    await databaseSession.withTransaction(async () => {
      for (const item of quote.orderItems) {
        const stockUpdate = await Product.updateOne(
          { _id: item.product, stock: { $gte: item.quantity } },
          { $inc: { stock: -item.quantity } },
          { session: databaseSession }
        );

        if (stockUpdate.modifiedCount !== 1) {
          const error = new Error(
            "A product went out of stock while the order was being placed"
          );
          error.statusCode = 409;
          throw error;
        }
      }

      if (quote.walletUsed > 0 && userId) {
        const walletDebit = await User.updateOne(
          { _id: userId, walletBalance: { $gte: quote.walletUsed } },
          { $inc: { walletBalance: -quote.walletUsed } },
          { session: databaseSession }
        );

        if (walletDebit.modifiedCount !== 1) {
          const error = new Error(
            "Your wallet balance changed before the order could be completed."
          );
          error.statusCode = 409;
          throw error;
        }
      }

      const isCodOrder = quote.paymentMethod === "cod";

      [completedOrder] = await Order.create(
        [
          {
            orderNumber,
            user: userId,
            customer: quote.cleanCustomer,
            items: quote.orderItems,
            deliveryFee: quote.deliveryFee,
            couponCode: quote.couponCode,
            discountAmount: quote.discountAmount,
            totalAmount: quote.totalAmount,
            deliveryType: quote.deliveryType,
            paymentMethod: quote.paymentMethod,
            // Nothing was collected online on this path.
            paymentStatus: isCodOrder ? "pending" : "paid",
            metaPurchaseEligibleAt: new Date(),
            deliveryChargePaid: !isCodOrder,
            deliveryChargeAmount: 0,
            codAmount: isCodOrder ? quote.totalAmount : 0,
            walletUsed: quote.walletUsed || 0,
            referralOwnerEmail: quote.referralOwnerEmail || "",
            referralBonus: quote.referralBonus || 0,
            referralCodeUsed: quote.referralCodeUsed || "",
            referralOwnerUser: quote.referralOwnerUser || null,
            referralShareAmount: quote.referralShareAmount || 0,
          },
        ],
        { session: databaseSession }
      );

      try {
        await incrementCouponUsage(
          quote.couponCode,
          quote.cleanCustomer?.email,
          databaseSession
        );
      } catch (error) {
        console.error("Coupon usage increment failed:", error.message);
      }

      if (userId) {
        await User.findByIdAndUpdate(
          userId,
          { $set: quote.cleanCustomer },
          { session: databaseSession, runValidators: true }
        );
      }

      await recordWalletSpend({
        userId,
        order: completedOrder,
        amount: quote.walletUsed,
        session: databaseSession,
      });

      // Referral bonus stays pending for the admin to approve, exactly like
      // the Razorpay path.
      if (quote.referralOwnerEmail && quote.referralBonus > 0) {
        const referralOwner = await User.findOne({
          email: quote.referralOwnerEmail,
        }).session(databaseSession);

        if (referralOwner) {
          await WalletTransaction.create(
            [
              {
                user: referralOwner._id,
                type: "referral",
                status: "pending",
                amount: quote.referralBonus,
                order: completedOrder._id,
                orderNumber: completedOrder.orderNumber,
                orderAmount: completedOrder.totalAmount,
                buyerName: completedOrder.customer?.name || "",
                couponCode: completedOrder.couponCode,
              },
            ],
            { session: databaseSession }
          );
        }
      }
    });
  } finally {
    await databaseSession.endSession();
  }

  if (completedOrder) {
    sendOrderEmails(completedOrder).catch((error) =>
      console.error("Order email failed:", error.message)
    );
    sendPurchaseConversionForOrder({
      order: completedOrder,
      tracking,
      OrderModel: Order,
    }).catch((error) =>
      console.error("Meta CAPI Purchase dispatch failed:", error.message)
    );
  }

  return completedOrder;
};

app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "DEALROOT backend is running",
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    service: "dealroot-backend",
    database:
      mongoose.connection.readyState === 1 ? "connected" : "not connected",
  });
});
// ===========================
// SEO — sitemap.xml + robots.txt
// ===========================
// Canonical STOREFRONT domain (the sitemap lists frontend URLs, not this API).
// Keep in sync with SITE_URL in dealroot-shopping/src/seo/seoConfig.js.
const seoSiteUrl = "https://www.dealroot.store";

app.get("/sitemap.xml", async (req, res) => {
  try {
    const products = await Product.find({})
      .select("title updatedAt")
      .sort({ updatedAt: -1 });

    const staticPages = [
      { path: "/", priority: "1.0", freq: "daily" },
      { path: "/about", priority: "0.6", freq: "monthly" },
      { path: "/brands", priority: "0.6", freq: "monthly" },
      { path: "/contact", priority: "0.5", freq: "monthly" },
      { path: "/become-a-seller", priority: "0.5", freq: "monthly" },
      { path: "/privacy", priority: "0.3", freq: "yearly" },
      { path: "/terms", priority: "0.3", freq: "yearly" },
      { path: "/shipping", priority: "0.4", freq: "yearly" },
      { path: "/refund", priority: "0.4", freq: "yearly" },
    ];

    const pageUrl = function (pagePath) {
      return seoSiteUrl + (pagePath === "/" ? "" : pagePath);
    };

    const urlBlocks = [];

    staticPages.forEach(function (page) {
      urlBlocks.push(
        "  <url>\n" +
          "    <loc>" + pageUrl(page.path) + "</loc>\n" +
          "    <changefreq>" + page.freq + "</changefreq>\n" +
          "    <priority>" + page.priority + "</priority>\n" +
          "  </url>"
      );
    });

    products.forEach(function (product) {
      const lastmod = product.updatedAt
        ? product.updatedAt.toISOString().slice(0, 10)
        : "";
      let block =
        "  <url>\n" +
        "    <loc>" + seoSiteUrl + "/product/" + product._id + "</loc>\n";
      if (lastmod) {
        block += "    <lastmod>" + lastmod + "</lastmod>\n";
      }
      block +=
        "    <changefreq>weekly</changefreq>\n" +
        "    <priority>0.8</priority>\n" +
        "  </url>";
      urlBlocks.push(block);
    });

    const urls = urlBlocks.join("\n");

    res.set("Content-Type", "application/xml");
    res.send(
      '<?xml version="1.0" encoding="UTF-8"?>\n' +
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
        urls +
        "\n</urlset>"
    );
  } catch (error) {
    console.error("Sitemap generation failed:", error.message);
    res.status(500).send("Could not generate sitemap");
  }
});

app.get("/robots.txt", function (req, res) {
  res.set("Content-Type", "text/plain");
  res.send(
    [
      "User-agent: *",
      "Allow: /",
      "Disallow: /admin",
      "",
      "Sitemap: " + seoSiteUrl + "/sitemap.xml",
      "Sitemap: https://dealroot-backend.onrender.com/sitemap.xml",
      "",
    ].join("\n")
  );
});

app.post("/api/admin/login", adminLoginLimiter, async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  const normaliseForComparison = (value) =>
    Buffer.from(String(value).slice(0, 256).padEnd(256));

  const isCorrectEmail = crypto.timingSafeEqual(
    normaliseForComparison(email),
    normaliseForComparison(
      String(process.env.ADMIN_EMAIL).toLowerCase()
    )
  );

  const isCorrectPassword = await bcrypt.compare(
    password,
    process.env.ADMIN_PASSWORD_HASH
  );

  if (!isCorrectEmail || !isCorrectPassword) {
    return res.status(401).json({
      success: false,
      message: "Invalid email or password",
    });
  }

  const token = jwt.sign(
    { role: "admin", email },
    jwtSecret,
    { expiresIn: "8h" }
  );

  res.json({
    success: true,
    token,
    admin: { email },
  });
});


// Admin-only email diagnostics — report SMTP config health WITHOUT exposing secrets.

// Admin-only: raw TCP reachability probe from this server. Helps diagnose
// why SMTP connections hang on some cloud hosts (e.g. Render Singapore).
app.get("/api/admin/net-test", requireAdmin, async (req, res) => {
  const probe = (host, port, timeoutMs) =>
    new Promise((resolve) => {
      const sock = new net.Socket();
      const done = (result) => {
        sock.destroy();
        resolve(result);
      };
      sock.setTimeout(timeoutMs || 5000);
      sock.once("connect", () => done({ host, port, ok: true, ms: 0 }));
      sock.once("timeout", () => done({ host, port, ok: false, error: "timeout" }));
      sock.once("error", (e) => done({ host, port, ok: false, error: e.code || e.message }));
      sock.connect(port, host);
    });

  (async () => {
    const results = await Promise.all([
      probe("smtp.gmail.com", 465),
      probe("smtp.gmail.com", 587),
      probe("smtp-relay.gmail.com", 465),
      probe("smtp-relay.gmail.com", 587),
      probe("smtp.sendgrid.net", 587),
      probe("smtp-relay.brevo.com", 587),
      probe("smtp.mailgun.org", 587),
      probe("smtp.resend.com", 587),
      probe("smtp.mailersend.net", 587),
      probe("gmail.googleapis.com", 443),
      probe("google.com", 443),
    ]);
    res.json({ success: true, results });
  })();
});

app.get("/api/admin/email-status", requireAdmin, async (req, res) => {
  try {
    const brevoMode = Boolean(process.env.BREVO_API_KEY);
    const senderEmail = brevoMode ? brevoSenderEmail() : String(process.env.EMAIL_USER || "");
    const senderDomain = senderEmail.split("@")[1] || "";
    const status = {
      transport: brevoMode ? "brevo-api" : "gmail-smtp",
      emailUserSet: Boolean(process.env.EMAIL_USER),
      emailPassSet: Boolean(process.env.EMAIL_PASS),
      brevoKeySet: brevoMode,
      adminEmailSet: Boolean(process.env.ADMIN_EMAIL),
      dryRun: process.env.ORDER_STATUS_EMAIL_DRY_RUN === "true",
      from: process.env.EMAIL_USER ? String(process.env.EMAIL_USER).replace(/./g, (c, i) => (i < 3 ? c : "*")) : null,
      // Deliverability: a relay sending "from" a gmail.com address cannot pass
      // DMARC, so providers defer or reject it ("Delivery incomplete").
      senderDomain: senderDomain || null,
      senderIsFreeMailbox: brevoMode ? FREE_MAIL_DOMAINS.test(senderEmail) : false,
    };

    if (status.senderIsFreeMailbox) {
      status.deliverability = {
        ok: false,
        problem:
          "Brevo se @" +
          senderDomain +
          " address se mail ja raha hai. Gmail/Yahoo apne domain ka DMARC enforce karte hain, isliye aise mails defer ya reject hote hain (\"Delivery incomplete\").",
        fix:
          "Brevo me dealroot.store domain verify karein (SPF + DKIM), phir BREVO_SENDER_EMAIL=orders@dealroot.store set karein. EMAIL_USER (Gmail) sirf reply-to rahega.",
      };
    } else {
      status.deliverability = { ok: true };
    }

    if (!process.env.EMAIL_USER) {
      status.smtp = "not-configured: EMAIL_USER missing";
    } else if (!brevoMode && !process.env.EMAIL_PASS) {
      status.smtp = "not-configured: EMAIL_PASS missing (set BREVO_API_KEY for production or EMAIL_PASS locally)";
    } else {
      // verify() can hang forever when SMTP is unreachable — enforce a cap.
      try {
        await Promise.race([
          transporter.verify(),
          new Promise((_, reject) =>
            setTimeout(() => reject(new Error("SMTP verify timed out")), 8000)
          ),
        ]);
        status.smtp = "ok";
      } catch (e) {
        status.smtp = "fail: " + (e.message || "SMTP error");
      }
    }

    res.json({ success: true, status });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not check email status" });
  }
});

// Admin-only: send a test email to the configured ADMIN_EMAIL so the owner can
// verify the SMTP credentials work from the deployed server.
app.post("/api/admin/email-test", requireAdmin, async (req, res) => {
  try {
    const to = String(process.env.ADMIN_EMAIL || process.env.EMAIL_USER || "").trim();
    if (!to) {
      return res.status(400).json({ success: false, message: "No ADMIN_EMAIL configured on this server" });
    }
    if (!process.env.EMAIL_USER || (!process.env.BREVO_API_KEY && !process.env.EMAIL_PASS)) {
      return res.status(400).json({
        success: false,
        message:
          "Email is not configured on this server — set EMAIL_USER + BREVO_API_KEY (production) or EMAIL_USER + EMAIL_PASS (local).",
      });
    }

    const info = await transporter.sendMail({
      from: '"DEALROOT Beauty" <' + process.env.EMAIL_USER + ">",
      to,
      subject: "DEALROOT test email ✅",
      html:
        '<div style="font-family:Arial;padding:30px;text-align:center">' +
        '<h1 style="color:#e21c48">DEALROOT BEAUTY</h1>' +
        "<p>If you can read this, order confirmation emails are working correctly.</p>" +
        '<p style="color:#999;font-size:12px">Sent from the deployed server at ' +
        new Date().toLocaleString("en-IN") +
        "</p></div>",
    });

    res.json({
      success: true,
      message: "Test email sent to " + to + " (message id: " + info.messageId + ")",
    });
  } catch (e) {
    res.status(500).json({
      success: false,
      message: "Email failed: " + (e.message || "unknown error"),
    });
  }
});


const loginOtpSendLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false,
  message: { success: false, message: "Too many code requests. Try again in 15 minutes." },
});
const loginOtpVerifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 25, standardHeaders: true, legacyHeaders: false,
  message: { success: false, message: "Too many attempts. Try again in 15 minutes." },
});
const normalizeLoginEmail = (value) => typeof value === "string" ? value.trim().toLowerCase() : "";
const validLoginEmail = (email) => email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
const loginOtpDigest = (email, otp) => crypto.createHmac("sha256", jwtSecret)
  .update("dealroot-login-otp-v1:" + email + ":" + otp).digest("hex");

app.post("/api/auth/login-otp/request", loginOtpSendLimiter, async (req, res) => {
  const email = normalizeLoginEmail(req.body?.email);
  if (!validLoginEmail(email)) return res.status(400).json({ success: false, message: "Enter a valid email address." });
  const now = new Date();
  const otp = String(crypto.randomInt(100000, 1000000));
  const digest = loginOtpDigest(email, otp);
  try {
    // Atomic per-address cooldown, independent of IP and server restarts.
    // Unique index makes concurrent upserts fail closed.
    try {
      await LoginOtp.findOneAndUpdate(
        { email, resendAt: { $lte: now } },
        { $set: { digest, expiresAt: new Date(+now + 600000), resendAt: new Date(+now + 60000), attempts: 0, consumed: false } },
        { upsert: true, new: true }
      );
    } catch (error) {
      if (error?.code === 11000) return res.status(429).json({ success: false, message: "Please wait 60 seconds before requesting another code." });
      throw error;
    }
    try {
      await sendOTP(email, otp, "Your Dealroot sign-in code", "Sign in to Dealroot", "Use this code to securely continue shopping:");
    } catch {
      await LoginOtp.deleteOne({ email, digest }).catch(() => {});
      return res.status(503).json({ success: false, message: "Could not send the code. Please try again or use password login." });
    }
    return res.json({ success: true, message: "Verification code sent. Check your email.", resendIn: 60 });
  } catch {
    return res.status(503).json({ success: false, message: "Could not send the code. Please try again." });
  }
});

app.post("/api/auth/login-otp/verify", loginOtpVerifyLimiter, async (req, res) => {
  const email = normalizeLoginEmail(req.body?.email);
  const otp = typeof req.body?.otp === "string" ? req.body.otp.trim() : "";
  if (!validLoginEmail(email) || !/^\d{6}$/.test(otp)) return res.status(400).json({ success: false, message: "Enter your email and 6-digit code." });
  const digest = loginOtpDigest(email, otp);
  try {
    // Atomically consume only the matching unexpired code. Concurrent requests
    // cannot issue multiple sessions from the same challenge.
    const filter = { email, expiresAt: { $gt: new Date() }, consumed: false, attempts: { $lt: 5 } };
    const challenge = await LoginOtp.findOneAndUpdate({ ...filter, digest }, { $set: { consumed: true } });
    if (!challenge) {
      await LoginOtp.updateOne({ ...filter, digest: { $ne: digest } }, { $inc: { attempts: 1 } });
      return res.status(401).json({ success: false, message: "Invalid or expired code. Request a new code after five attempts." });
    }
    let user = await User.findOne({ email });
    let created = false;
    if (!user) {
      try {
        user = await User.create({
          name: "Customer",
          email,
          passwordHash: await bcrypt.hash(crypto.randomBytes(32).toString("hex"), 12),
          loginOtpEnabled: true,
        });
        created = true;
      } catch (error) {
        if (error?.code !== 11000) throw error;
        user = await User.findOne({ email });
        if (!user) throw error;
      }
    }
    // Do not automatically link a password account whose email was never verified.
    // Existing users retain password sign-in; enrollment requires a separate secure flow.
    if (!user.loginOtpEnabled) return res.status(409).json({ success: false, code: "PASSWORD_REQUIRED", message: "This account uses a password. Sign in with your password or reset it." });
    if (!user.referralCode) {
      try {
        const referralCode = await generateReferralCode(user);
        await User.updateOne({ _id: user._id, referralCode: { $exists: false } }, { $set: { referralCode } });
        user = await User.findById(user._id);
      } catch { /* Referral backfill can recover; never block a verified login. */ }
    }
    const token = jwt.sign({ role: "user", userId: user._id }, jwtSecret, { expiresIn: "7d" });
    setUserSessionCookie(res, token);

    return res.json({ success: true, token, user: publicUser(user), created });
  } catch {
    return res.status(500).json({ success: false, message: "Could not sign in. Request a new code and try again." });
  }
});

app.post("/api/auth/signup", customerAuthLimiter, async (req, res) => {
  try {
    const name = String(req.body?.name || "").trim();
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = String(req.body?.password || "");

    if (name.length < 2) {
      return res.status(400).json({ success: false, message: "Please enter your full name" });
    }

    if (!/^\S+@\S+\.\S+$/.test(email)) {
      return res.status(400).json({ success: false, message: "Please enter a valid email address" });
    }

    if (password.length < 8) {
      return res.status(400).json({ success: false, message: "Password must be at least 8 characters" });
    }

    if (await User.exists({ email })) {
      return res.status(409).json({ success: false, message: "An account with this email already exists" });
    }

    const user = await User.create({
      name,
      email,
      passwordHash: await bcrypt.hash(password, 12),
    });

    user.referralCode = await generateReferralCode(user);
    await user.save();

    const token = jwt.sign({ role: "user", userId: user._id }, jwtSecret, { expiresIn: "7d" });

    setUserSessionCookie(res, token);

    res.status(201).json({ success: true, token, user: publicUser(user) });
  } catch (error) {
    if (error?.code === 11000) {
      return res.status(409).json({ success: false, message: "An account with this email already exists" });
    }
    res.status(500).json({ success: false, message: "Could not create your account" });
  }
});

app.post("/api/auth/login", customerAuthLimiter, async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = String(req.body?.password || "");
    const user = await User.findOne({ email }).select("+passwordHash");

    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      return res.status(401).json({ success: false, message: "Invalid email or password" });
    }

    const token = jwt.sign({ role: "user", userId: user._id }, jwtSecret, { expiresIn: "7d" });
    setUserSessionCookie(res, token);

    res.json({ success: true, token, user: publicUser(user) });
  } catch {
    res.status(500).json({ success: false, message: "Could not log in" });
  }
});

app.post("/api/auth/logout", (req, res) => {
  clearUserSessionCookie(res);
  res.json({ success: true });
});

app.post("/api/auth/forgot-password", passwordResetLimiter, async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();

    if (!email) {
      return res.status(400).json({
        success: false,
        message: "Please enter your email address",
      });
    }

    const user = await User.findOne({ email });

    if (!user) {
      return res.status(404).json({
        success: false,
        message: "Email not found",
      });
    }

    // crypto.randomInt keeps the reset code unpredictable (Math.random is not).
    const otp = String(crypto.randomInt(100000, 1000000));

    user.resetOTP = otp;
    user.otpExpiry = Date.now() + 10 * 60 * 1000;

    await user.save();

    await sendOTP(user.email, otp);

    res.json({
      success: true,
      message: "OTP sent successfully",
    });

  } catch (err) {

    console.log(err);

    res.status(500).json({
      success: false,
      message: "Failed to send OTP",
    });
  }
});

app.post("/api/auth/verify-otp", passwordResetLimiter, async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const otp = String(req.body?.otp || "").trim();

    if (!email || !otp) {
      return res.status(400).json({
        success: false,
        message: "Email and OTP are required",
      });
    }

    const user = await User.findOne({ email });

    if (!user) {
      return res.status(404).json({
        success: false,
        message: "User not found",
      });
    }

    if (!user.resetOTP || user.resetOTP !== otp) {
      return res.status(400).json({
        success: false,
        message: "Invalid OTP",
      });
    }

    if (!user.otpExpiry || user.otpExpiry < Date.now()) {
      return res.status(400).json({
        success: false,
        message: "OTP expired",
      });
    }

    res.json({
      success: true,
      message: "OTP verified",
    });

  } catch (err) {
    console.log(err);

    res.status(500).json({
      success: false,
      message: "Server Error",
    });
  }
});

app.post("/api/auth/reset-password", passwordResetLimiter, async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const otp = String(req.body?.otp || "").trim();
    const password = typeof req.body?.password === "string" ? req.body.password : "";

    if (!email || !otp) {
      return res.status(400).json({
        success: false,
        message: "Email and OTP are required",
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        success: false,
        message: "Password must be at least 8 characters long",
      });
    }

    const user = await User.findOne({
      email,
    }).select("+passwordHash");

    if (!user) {
      return res.status(404).json({
        success: false,
        message: "User not found",
      });
    }

    if (
      !user.resetOTP ||
      user.resetOTP !== otp ||
      !user.otpExpiry ||
      user.otpExpiry < Date.now()
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid or expired OTP",
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    user.passwordHash = hashedPassword;
    user.resetOTP = "";
    user.otpExpiry = null;

    await user.save();

    res.json({
      success: true,
      message: "Password reset successfully",
    });

  } catch (err) {
    console.log(err);

    res.status(500).json({
      success: false,
      message: "Server Error",
    });
  }
});



// ===========================
// LOGIN & SECURITY
// ===========================
// Change email: the OTP is emailed to the CURRENT email address first, so an
// account can only be moved to a new email by someone who can read its inbox.
app.post("/api/auth/request-email-change", requireUser, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId);
    if (!user) return res.status(404).json({ success: false, message: "Account not found" });

    const newEmail = String(req.body?.newEmail || "").trim().toLowerCase();

    if (!/^\S+@\S+\.\S+$/.test(newEmail)) {
      return res.status(400).json({ success: false, message: "Please enter a valid email address" });
    }

    if (newEmail === user.email) {
      return res.status(400).json({ success: false, message: "This is already your email address" });
    }

    if (await User.exists({ email: newEmail })) {
      return res.status(409).json({ success: false, message: "An account with this email already exists" });
    }

    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    user.pendingEmail = newEmail;
    user.pendingPhone = "";
    user.changeOTP = otp;
    user.otpExpiry = Date.now() + 10 * 60 * 1000;
    await user.save();

    await sendOTP(
      user.email,
      otp,
      "Dealroot Email Change OTP",
      "Change your email address",
      "Enter this code to confirm changing your DEALROOT email to the new one:"
    );

    res.json({ success: true, message: "OTP sent to your current email" });
  } catch (err) {
    console.log(err);
    res.status(500).json({ success: false, message: "Failed to send OTP" });
  }
});

app.post("/api/auth/verify-email-change", requireUser, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId);
    if (!user) return res.status(404).json({ success: false, message: "Account not found" });

    const otp = String(req.body?.otp || "").trim();

    if (!user.pendingEmail) {
      return res.status(400).json({ success: false, message: "No email change requested. Please request an OTP first." });
    }

    if (user.changeOTP !== otp) {
      return res.status(400).json({ success: false, message: "Invalid OTP" });
    }

    if (!user.otpExpiry || user.otpExpiry < Date.now()) {
      return res.status(400).json({ success: false, message: "OTP expired. Please request a new one." });
    }

    // Re-check the new email is still free (another account may have taken
    // it between the request and the verification).
    const takenEmail = await User.exists({
      email: user.pendingEmail,
      _id: { $ne: user._id },
    });

    if (takenEmail) {
      user.pendingEmail = "";
      user.changeOTP = "";
      user.otpExpiry = null;
      await user.save();
      return res.status(409).json({ success: false, message: "An account with this email already exists" });
    }

    user.email = user.pendingEmail;
    // This legacy flow verifies the old email, not ownership of the new email.
    user.loginOtpEnabled = false;
    user.pendingEmail = "";
    user.changeOTP = "";
    user.otpExpiry = null;
    await user.save();

    res.json({ success: true, message: "Email changed successfully", user: publicUser(user) });
  } catch (err) {
    console.log(err);
    res.status(500).json({ success: false, message: "Server Error" });
  }
});

// Change mobile number: same pattern — OTP emailed to the current email.
app.post("/api/auth/request-phone-change", requireUser, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId);
    if (!user) return res.status(404).json({ success: false, message: "Account not found" });

    const newPhone = String(req.body?.newPhone || "").replace(/\D/g, "");

    if (newPhone.length !== 10) {
      return res.status(400).json({ success: false, message: "Please enter a valid 10-digit mobile number" });
    }

    if (newPhone === user.phone) {
      return res.status(400).json({ success: false, message: "This is already your mobile number" });
    }

    // Reject numbers already registered to another account.
    const takenPhone = await User.exists({
      phone: newPhone,
      _id: { $ne: user._id },
    });

    if (takenPhone) {
      return res.status(409).json({ success: false, message: "An account with this mobile number already exists" });
    }

    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    user.pendingPhone = newPhone;
    user.pendingEmail = "";
    user.changeOTP = otp;
    user.otpExpiry = Date.now() + 10 * 60 * 1000;
    await user.save();

    await sendOTP(
      user.email,
      otp,
      "Dealroot Mobile Number Change OTP",
      "Change your mobile number",
      "Enter this code to confirm updating your DEALROOT mobile number:"
    );

    res.json({ success: true, message: "OTP sent to your current email" });
  } catch (err) {
    console.log(err);
    res.status(500).json({ success: false, message: "Failed to send OTP" });
  }
});

app.post("/api/auth/verify-phone-change", requireUser, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId);
    if (!user) return res.status(404).json({ success: false, message: "Account not found" });

    const otp = String(req.body?.otp || "").trim();

    if (!user.pendingPhone) {
      return res.status(400).json({ success: false, message: "No mobile change requested. Please request an OTP first." });
    }

    if (user.changeOTP !== otp) {
      return res.status(400).json({ success: false, message: "Invalid OTP" });
    }

    if (!user.otpExpiry || user.otpExpiry < Date.now()) {
      return res.status(400).json({ success: false, message: "OTP expired. Please request a new one." });
    }

    // Re-check the new number is still free (another account may have taken
    // it between the request and the verification).
    const takenPhone = await User.exists({
      phone: user.pendingPhone,
      _id: { $ne: user._id },
    });

    if (takenPhone) {
      user.pendingPhone = "";
      user.changeOTP = "";
      user.otpExpiry = null;
      await user.save();
      return res.status(409).json({ success: false, message: "An account with this mobile number already exists" });
    }

    user.phone = user.pendingPhone;
    user.pendingPhone = "";
    user.changeOTP = "";
    user.otpExpiry = null;
    await user.save();

    res.json({ success: true, message: "Mobile number updated successfully", user: publicUser(user) });
  } catch (err) {
    console.log(err);
    res.status(500).json({ success: false, message: "Server Error" });
  }
});

// Change password — always verify the current password first.
app.post("/api/auth/change-password", requireUser, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId).select("+passwordHash");
    if (!user) return res.status(404).json({ success: false, message: "Account not found" });

    const currentPassword = String(req.body?.currentPassword || "");
    const newPassword = String(req.body?.newPassword || "");

    if (!(await bcrypt.compare(currentPassword, user.passwordHash))) {
      return res.status(400).json({ success: false, message: "Current password is incorrect" });
    }

    if (newPassword.length < 8) {
      return res.status(400).json({ success: false, message: "New password must be at least 8 characters" });
    }

    user.passwordHash = await bcrypt.hash(newPassword, 12);
    await user.save();

    res.json({ success: true, message: "Password changed successfully" });
  } catch (err) {
    console.log(err);
    res.status(500).json({ success: false, message: "Server Error" });
  }
});

// Personal referral program — apply a friend's referral code to permanently
// link this account to them. One-time only: once set, it can't be changed
// or cleared by the customer (only the admin can override it from the admin
// panel). From then on, every order this account places automatically
// earns the friend 50% of that order's subtotal as wallet cashback once
// delivered — see buildOnlinePaymentQuote/creditReferralBonus. This account
// itself earns nothing from the link; it only earns cashback by applying an
// actual coupon code at checkout, a separate, unrelated feature.
app.post("/api/auth/apply-referral", requireUser, async (req, res) => {
  try {
    const normalizedCode = String(req.body?.code || "").trim().toUpperCase();

    if (!normalizedCode) {
      return res.status(400).json({ success: false, message: "Please enter a referral code" });
    }

    const me = await User.findById(req.user.userId);
    if (!me) {
      return res.status(404).json({ success: false, message: "Account not found" });
    }

    if (me.referredBy) {
      return res.status(400).json({
        success: false,
        message: "You've already applied a referral code — it can't be changed.",
      });
    }

    if (me.referralCode === normalizedCode) {
      return res.status(400).json({ success: false, message: "You can't use your own referral code" });
    }

    const owner = await User.findOne({ referralCode: normalizedCode });
    if (!owner || String(owner._id) === String(me._id)) {
      return res.status(400).json({ success: false, message: "Invalid referral code" });
    }

    me.referredBy = owner._id;
    me.referredByCode = owner.referralCode;
    await me.save();

    res.json({
      success: true,
      message: `Referral code ${owner.referralCode} applied! They'll now earn ${REFERRAL_SHARE_PERCENT}% cashback on every order you place, once delivered.`,
      user: publicUser(me),
    });
  } catch (err) {
    console.error("Apply referral error:", err);
    res.status(500).json({ success: false, message: "Server Error" });
  }
});

app.get("/api/auth/me", requireUser, async (req, res) => {
  const user = await User.findById(req.user.userId);
  if (!user) return res.status(404).json({ success: false, message: "Account not found" });

  // Safety net for accounts created before the referral program existed —
  // the startup backfill should already have covered everyone, but assign
  // one here too if it's somehow still missing.
  if (!user.referralCode) {
    user.referralCode = await generateReferralCode(user);
    await user.save();
  }

  res.json({ success: true, user: publicUser(user) });
});

app.put("/api/auth/me", requireUser, async (req, res) => {
  try {
    const body = req.body || {};
    let update;

    if (Array.isArray(body.addresses)) {
      // Address-book mode: validate every address and keep the flat fields in
      // sync with the default address (orders still read the flat fields).
      const cleanAddress = (a) => ({
        name: String(a?.name || "").trim(),
        phone: String(a?.phone || "").replace(/\D/g, ""),
        address: String(a?.address || "").trim(),
        state: String(a?.state || "").trim(),
        city: String(a?.city || "").trim(),
        pincode: String(a?.pincode || "").replace(/\D/g, ""),
        isDefault: Boolean(a?.isDefault),
      });

      const addresses = body.addresses
        .filter(
          (a) =>
            a &&
            (String(a.name || "").trim() ||
              String(a.phone || "").trim() ||
              String(a.address || "").trim() ||
              String(a.state || "").trim() ||
              String(a.city || "").trim() ||
              String(a.pincode || "").trim())
        )
        .map(cleanAddress);

      if (addresses.length > 10)
        throw new Error("You can save up to 10 addresses");

      for (const a of addresses) {
        if (!a.name) throw new Error("Please enter the recipient name for every address");
        if (a.phone.length !== 10)
          throw new Error(`Please enter a valid 10-digit mobile number for ${a.name}`);
        if (!a.address) throw new Error(`Please enter the complete address for ${a.name}`);
        if (!a.city) throw new Error(`Please enter the city for ${a.name}`);
        if (!a.state) throw new Error(`Please enter the state for ${a.name}`);
        if (a.pincode.length !== 6)
          throw new Error(`Please enter a valid 6-digit pincode for ${a.name}`);
      }

      // Exactly one address may be the default: the first one flagged wins
      // and every other is forced off, even if the client sent duplicates.
      const firstDefault = addresses.findIndex((a) => a.isDefault);
      const normalized = addresses.map((a, i) => ({
        ...a,
        isDefault: i === (firstDefault >= 0 ? firstDefault : 0),
      }));
      const defaultAddr = normalized.find((a) => a.isDefault) || normalized[0] || {};

      update = {
        name: String(body.name || "").trim() || defaultAddr.name || "",
        phone:
          String(body.phone || "").replace(/\D/g, "") ||
          defaultAddr.phone ||
          "",
        address: defaultAddr.address || "",
        state: defaultAddr.state || "Uttar Pradesh",
        city: defaultAddr.city || "Kanpur",
        pincode: defaultAddr.pincode || "",
        addresses: normalized,
      };

      if (update.name.length < 2) throw new Error("Please enter your full name");
      if (update.phone && update.phone.length !== 10)
        throw new Error("Please enter a valid 10-digit mobile number");
    } else {
      // Legacy single-address update
      const phone = String(body.phone || "").replace(/\D/g, "");
      const pincode = String(body.pincode || "").replace(/\D/g, "");
      update = {
        name: String(body.name || "").trim(),
        phone,
        address: String(body.address || "").trim(),
        state: String(body.state || "").trim(),
        city: String(body.city || "").trim(),
        pincode,
      };

      if (update.name.length < 2) throw new Error("Please enter your full name");
      if (phone && phone.length !== 10)
        throw new Error("Please enter a valid 10-digit mobile number");
      if (pincode && pincode.length !== 6)
        throw new Error("Please enter a valid 6-digit pincode");
    }

    // Instagram is part of the profile in both update modes above, so it's
    // applied separately from the address fields.
    if (body.instagram !== undefined) {
      const instagram = normalizeInstagram(body.instagram);
      if (!isValidInstagramHandle(instagram)) {
        throw new Error(
          "Enter a valid Instagram username (letters, numbers, dots and underscores only)"
        );
      }
      update.instagram = instagram;
    }

    const user = await User.findByIdAndUpdate(req.user.userId, update, {
      new: true,
      runValidators: true,
    });
    if (!user) return res.status(404).json({ success: false, message: "Account not found" });
    res.json({ success: true, user: publicUser(user) });
  } catch (error) {
    res.status(400).json({ success: false, message: error.message || "Could not save profile" });
  }
});

// ─── Live courier tracking ────────────────────────────────────────────────
// Delhivery's Track API returns every scan for a waybill. We call it from the
// server (token never reaches the browser), cache each AWB for 10 minutes to
// stay far below the 750 requests / 5 minutes limit, and hand the storefront a
// small normalised object so the timeline renders identically for every order.
const DELHIVERY_TRACK_URL = "https://track.delhivery.com/api/v1/packages/json/";
const SHIPMENT_CACHE_TTL_MS = 10 * 60 * 1000;
const shipmentCache = new Map();

const toIsoDate = (value) => {
  if (!value) return "";
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString();
};

const normalizeDelhiveryShipment = (awb, shipment) => {
  if (!shipment || typeof shipment !== "object") return null;

  const scans = (Array.isArray(shipment.Scans) ? shipment.Scans : [])
    .map((scan) => {
      const detail = scan?.ScanDetail || scan?.ScanDetail?.ScanDetail || {};
      const at = toIsoDate(
        scan?.ScanDate ||
          scan?.["SL Date"] ||
          scan?.StatusDateTime ||
          detail?.ScanDateTime
      );
      const text = String(
        detail?.Scan || detail?.Instructions || scan?.Scan || ""
      ).trim();

      if (!at && !text) return null;

      return {
        at,
        text,
        city: String(scan?.City || scan?.Location || "").trim(),
      };
    })
    .filter(Boolean)
    // Oldest first, matching the order status timeline on the same page.
    .sort((a, b) => new Date(a.at || 0) - new Date(b.at || 0));

  const expectedRaw =
    shipment.ExpectedDeliveryDate ||
    shipment["Expected Delivery Date"] ||
    shipment.EstimatedDeliveryDate ||
    "";

  return {
    courier: "delhivery",
    awb,
    status: String(shipment.Status || shipment.StatusType || "").trim(),
    statusAt: toIsoDate(shipment.StatusDateTime),
    expectedDelivery: String(expectedRaw || "").trim().slice(0, 10),
    origin: String(shipment.Origin || "").trim(),
    destination: String(shipment.Destination || "").trim(),
    scans,
  };
};

const fetchDelhiveryShipment = async (awb) => {
  const token = String(process.env.DELHIVERY_API_TOKEN || "").trim();
  const cleanAwb = String(awb || "").trim();

  if (!token || !cleanAwb) return null;

  const cached = shipmentCache.get(cleanAwb);
  if (cached && Date.now() - cached.at < SHIPMENT_CACHE_TTL_MS) {
    return cached.shipment;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);

  try {
    const response = await fetch(
      `${DELHIVERY_TRACK_URL}?waybill=${encodeURIComponent(cleanAwb)}`,
      {
        headers: {
          Authorization: `Token ${token}`,
          Accept: "application/json",
        },
        signal: controller.signal,
      }
    );

    if (!response.ok) {
      console.warn(
        `Delhivery tracking failed for ${cleanAwb}: HTTP ${response.status}`
      );
      return cached?.shipment || null;
    }

    const data = await response.json();
    const rawShipment = data?.ShipmentData?.[0]?.Shipment;
    const shipment = normalizeDelhiveryShipment(cleanAwb, rawShipment);

    if (!shipment) return cached?.shipment || null;

    if (shipmentCache.size > 500) shipmentCache.clear();
    shipmentCache.set(cleanAwb, { at: Date.now(), shipment });
    return shipment;
  } catch (error) {
    console.warn(`Delhivery tracking error for ${cleanAwb}: ${error.message}`);
    return cached?.shipment || null;
  } finally {
    clearTimeout(timer);
  }
};

// Ship24 is the fallback: one API for Delhivery, Blue Dart and most other
// couriers, so the storefront still gets scans when a direct courier API token
// is not available (Delhivery needs a verified business account).
// Ship24 sells two products on different endpoints: per-shipment
// (/trackers/track) and cheaper per-call (/tracking/search) with a free tier.
// We try the per-shipment one first, then the per-call one, so whichever plan
// the seller subscribed to works without a code change.
const SHIP24_ENDPOINTS = [
  {
    url: "https://api.ship24.com/public/v1/trackers/track",
    body: (awb) => ({ trackingNumber: awb, destinationCountry: "IN" }),
  },
  {
    url: "https://api.ship24.com/public/v1/tracking/search",
    body: (awb) => ({ trackingNumber: awb, destinationCountryCode: "IN" }),
  },
];
const SHIP24_STATUS_LABELS = {
  info_received: "Shipment info received",
  in_transit: "In transit",
  out_for_delivery: "Out for delivery",
  failed_attempt: "Delivery attempted",
  available_for_pickup: "Available for pickup",
  delivered: "Delivered",
  exception: "Shipment exception",
  pending: "Awaiting courier update",
};
const ship24Cache = new Map();
// Per-call plans charge every request, so keep results for half an hour.
const SHIP24_CACHE_TTL_MS = 30 * 60 * 1000;

const ship24StatusLabel = (milestone, fallback) => {
  const key = String(milestone || "").trim().toLowerCase();
  return SHIP24_STATUS_LABELS[key] || String(fallback || "").trim();
};

const normalizeShip24Tracking = (awb, tracking) => {
  if (!tracking || typeof tracking !== "object") return null;

  const shipment = tracking.shipment || {};
  const events = Array.isArray(tracking.events) ? tracking.events : [];
  const delivery = shipment.delivery || {};
  const estimated =
    typeof delivery.estimatedDeliveryDate === "string"
      ? delivery.estimatedDeliveryDate
      : delivery.courierEstimatedDeliveryDate?.from || "";

  const scans = events
    .map((event) => {
      const at = toIsoDate(event?.occurrenceDatetime);
      const text = ship24StatusLabel(event?.statusMilestone, event?.status);

      if (!at && !text) return null;

      return { at, text, city: String(event?.location || "").trim() };
    })
    .filter(Boolean)
    .sort((a, b) => new Date(a.at || 0) - new Date(b.at || 0));

  const latest = events[0] || {};

  return {
    courier: "ship24",
    awb,
    status: ship24StatusLabel(shipment.statusMilestone, latest.status),
    statusAt: toIsoDate(shipment.statusUpdateDate || latest.occurrenceDatetime),
    expectedDelivery: String(estimated || "").trim().slice(0, 10),
    origin: String(shipment.originCountryCode || "").trim(),
    destination: String(shipment.destinationCountryCode || "").trim(),
    scans,
  };
};

const fetchShip24Shipment = async (awb) => {
  const apiKey = String(process.env.SHIP24_API_KEY || "").trim();
  const cleanAwb = String(awb || "").trim();

  if (!apiKey || !cleanAwb) return null;

  const cached = ship24Cache.get(cleanAwb);
  if (cached && Date.now() - cached.at < SHIP24_CACHE_TTL_MS) {
    return cached.shipment;
  }

  // Ship24 fetches from the courier synchronously on the first call, which can
  // take up to a minute; we wait 20s and fall back gracefully instead of
  // hanging the customer's tracking page.
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);

  try {
    let lastStatus = 0;

    for (const endpoint of SHIP24_ENDPOINTS) {
      const response = await fetch(endpoint.url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify(endpoint.body(cleanAwb)),
        signal: controller.signal,
      });

      lastStatus = response.status;

      // A key is scoped to one product: a plan mismatch answers 401/403 here,
      // so try the other endpoint before giving up.
      if (!response.ok) {
        if ([401, 402, 403, 404].includes(response.status)) continue;
        break;
      }

      const data = await response.json();
      const tracking = data?.data?.trackings?.[0];
      const shipment = normalizeShip24Tracking(cleanAwb, tracking);

      if (!shipment) return cached?.shipment || null;

      if (ship24Cache.size > 500) ship24Cache.clear();
      ship24Cache.set(cleanAwb, { at: Date.now(), shipment });
      return shipment;
    }

    console.warn(
      `Ship24 tracking failed for ${cleanAwb}: HTTP ${lastStatus || "no response"}`
    );
    return cached?.shipment || null;
  } catch (error) {
    console.warn(`Ship24 tracking error for ${cleanAwb}: ${error.message}`);
    return cached?.shipment || null;
  } finally {
    clearTimeout(timer);
  }
};

// Direct courier API first (free), Ship24 as the fallback for every courier.
const fetchShipmentForOrder = async (courier, awb) => {
  if (String(courier || "").toLowerCase() === "delhivery") {
    const direct = await fetchDelhiveryShipment(awb);
    if (direct) return direct;
  }

  return fetchShip24Shipment(awb);
};

// Attach live courier scans to an order (or a list of orders) for the customer
// pages. Failures leave the order untouched, so a missing token or a courier
// outage just means the tracking link stays as the fallback.
const attachShipmentTracking = async (orders) => {
  const list = Array.isArray(orders) ? orders : [orders];

  return Promise.all(
    list.map(async (order) => {
      const courier = String(order?.courier || "").toLowerCase();
      const awb = String(order?.awb || "").trim();

      if (!order || !awb) return order;

      const shipment = await fetchShipmentForOrder(courier, awb);

      if (!shipment) return order;

      const plain =
        typeof order.toObject === "function" ? order.toObject() : { ...order };

      plain.shipment = shipment;
      return plain;
    })
  );
};

app.get("/api/auth/orders", requireUser, async (req, res) => {
  try {
    const account = await User.findById(req.user.userId)
      .select("email phone")
      .lean();
    const accountEmail = String(account?.email || "")
      .trim()
      .toLowerCase();

    // Orders are normally linked by user id, but a checkout completed while a
    // session was stale, or as a guest, can be saved without that link.
    // Matching the delivery email as well means a paid order always shows up
    // in the customer's own "My Orders" list instead of silently disappearing.
    const matchAny = [{ user: req.user.userId }];
    if (accountEmail) {
      matchAny.push({ "customer.email": accountEmail });
    }

    // The delivery phone is the second identifier: an order placed as a guest
    // (or with a different contact email) still belongs to this account when
    // the customer typed their own number at checkout.
    const accountPhone = String(account?.phone || account?.addresses?.[0]?.phone || "")
      .replace(/\D/g, "")
      .slice(-10);

    if (accountPhone.length === 10) {
      matchAny.push({ "customer.phone": { $regex: `${accountPhone}$` } });
    }

    // Case-insensitive comparison, because older orders can predate the
    // lowercase rule on customer.email.
    const orders = await Order.find({ $or: matchAny })
      .collation({ locale: "en", strength: 2 })
      .sort({ createdAt: -1 });

    const withTracking = await attachShipmentTracking(orders);
    const safeOrders = withTracking.map(publicOrder);

    res.json({ success: true, count: safeOrders.length, orders: safeOrders });
  } catch (error) {
    console.error("Customer orders could not be loaded:", error.message);
    res
      .status(500)
      .json({ success: false, message: "Could not load your orders" });
  }
});

// The customer's own wallet: current balance plus the ledger behind it, so
// "where did this money come from" is answerable without asking support.
app.get("/api/auth/wallet", requireUser, async (req, res) => {
  try {
    const account = await User.findById(req.user.userId)
      .select("walletBalance")
      .lean();

    if (!account) {
      return res
        .status(404)
        .json({ success: false, message: "Account not found" });
    }

    // buyerName (another customer's name, on referral entries) is deliberately
    // not selected — it is not this customer's information.
    const transactions = await WalletTransaction.find({
      user: req.user.userId,
    })
      .select("type status amount orderNumber couponCode note createdAt approvedAt")
      .sort({ createdAt: -1 })
      .limit(100)
      .lean();

    res.json({
      success: true,
      balance: Number(account.walletBalance) || 0,
      transactions,
    });
  } catch (error) {
    console.error("Customer wallet could not be loaded:", error.message);
    res
      .status(500)
      .json({ success: false, message: "Could not load your wallet" });
  }
});

// Pincode → city/state autofill (proxied server-side so the browser never
// calls the third-party API directly and we can normalise the response).
// Uses India Post's public pincode API — no key needed.
app.get("/api/pincode/:code", async (req, res) => {
  try {
    const code = String(req.params.code || "").replace(/\D/g, "");

    if (code.length !== 6) {
      return res
        .status(400)
        .json({ success: false, message: "Enter a valid 6-digit pincode" });
    }

    const response = await fetch(`https://api.postalpincode.in/pincode/${code}`);
    const data = await response.json();
    const result = Array.isArray(data) ? data[0] : null;
    const postOffice = result?.PostOffice?.[0];

    if (result?.Status !== "Success" || !postOffice) {
      return res
        .status(404)
        .json({ success: false, message: "Pincode not found" });
    }

    res.json({
      success: true,
      city: postOffice.District || postOffice.Block || postOffice.Name || "",
      state: postOffice.State || "",
    });
  } catch (error) {
    res
      .status(500)
      .json({ success: false, message: "Could not look up that pincode" });
  }
});

// Public order tracking — no login needed. An Order ID must be paired with
// the mobile number (or email) used at checkout, so a guessed Order ID alone
// doesn't expose someone else's address. Email-only lookup stays supported
// for customers who reach this from an old link.
app.post("/api/orders/track", trackOrderLimiter, async (req, res) => {
  try {
    const orderId = String(req.body?.orderId || "").trim().toUpperCase();
    const email = String(req.body?.email || "").trim().toLowerCase();
    const phone = String(req.body?.phone || "")
      .replace(/\D/g, "")
      .slice(-10);

    // The Order ID is always required. An email-only lookup used to dump every
    // order of that address (delivery name, phone, address), so a leaked email
    // was enough to read a stranger's history. The ID is the second secret now.
    if (!orderId) {
      return res.status(400).json({
        success: false,
        message:
          "Please enter your Order ID along with the mobile number used at checkout",
      });
    }

    if (!phone && !email) {
      return res.status(400).json({
        success: false,
        message:
          "Please enter the mobile number or email used at checkout along with your Order ID",
      });
    }

    let orders = [];

    if (orderId) {
      const order = await Order.findOne({ orderNumber: orderId });
      const orderPhone = String(order?.customer?.phone || "")
        .replace(/\D/g, "")
        .slice(-10);
      const orderEmail = String(order?.customer?.email || "")
        .trim()
        .toLowerCase();
      const phoneMatches = Boolean(phone) && orderPhone === phone;
      const emailMatches = Boolean(email) && orderEmail === email;

      if (order && (phoneMatches || emailMatches)) orders.push(order);
    }

    if (orders.length === 0) {
      return res.status(404).json({
        success: false,
        message: orderId
          ? "No order found for that Order ID and mobile number/email. Please double-check both."
          : "No order found. Please double-check your order ID or email.",
      });
    }

    const withTracking = await attachShipmentTracking(orders);
    const safeOrders = withTracking.map(publicOrder);

    res.json({ success: true, count: safeOrders.length, orders: safeOrders });
  } catch (error) {
    console.error("Track order failed:", error.message);
    res.status(500).json({
      success: false,
      message: "Could not track your order. Please try again.",
    });
  }
});

// The storefront reads this to show the live delivery charge (cart, checkout
// summary) instead of a hardcoded number that drifts from what is charged.
app.get("/api/store-settings", async (req, res) => {
  try {
    const settings = await getStoreSettings();

    res.json({ success: true, ...settings });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: "Could not load store settings",
    });
  }
});

app.get("/api/products", async (req, res) => {
  try {
    const { category, search, featured, dealType } = req.query;
    const filter = {};

    if (category && category !== "All") {
      filter.category = category;
    }

    if (featured === "true") {
      filter.isFeatured = true;
    }

    if (dealType && dealType !== "none") {
      if (!allowedDealTypes.includes(String(dealType))) {
        return res.status(400).json({
          success: false,
          message: "Please choose a valid deal section",
        });
      }

      // Price-based automatic filtering: the ₹99 deal shows every
      // product priced at or below ₹99, the ₹199 deal everything
      // at or below ₹199 — no manual dealType tagging needed.
      const dealLimit = Number(dealType);
      if (Number.isFinite(dealLimit) && dealLimit > 0) {
        filter.price = { $lte: dealLimit };
      } else {
        filter.dealType = String(dealType);
      }
    }

    if (search) {
      // Escape the term so a crafted search like "(((((" can't turn into a
      // catastrophic-backtracking regex and stall the API.
      const searchTerm = String(search).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

      filter.$or = ["title", "brand", "category"].map((key) => ({
        [key]: {
          $regex: searchTerm,
          $options: "i",
        },
      }));
    }

    // Legacy data: products that belonged to the retired Tryout program are
    // still hidden from shoppers, while the admin panel can list them so they
    // can be edited or deleted.
    let viewer = null;
    const bearer = readBearerToken(req);
    if (bearer) {
      try {
        viewer = jwt.verify(bearer, jwtSecret);
      } catch {
        viewer = null;
      }
    }

    if (viewer?.role !== "admin") {
      filter.tryoutOnly = { $ne: true };
    }

    const products = await Product.find(filter)
      .select("brand title price mrp rating reviews images badge stock dealType freeDelivery category createdAt marketplaceLinks buyLink buyLinkLabel buyLinkTerms tnc")
      .sort({ createdAt: -1 })
      .lean();

    // Annotate each product with isDropship so the storefront can display the
    // "Wallet Redeem Product" badge only on non-dropship (high-margin) items.
    const productIds = products.map((p) => p._id);
    const dropshipRecords = await DropshipProduct.find({
      product: { $in: productIds },
    })
      .select("product")
      .lean();
    const dropshipProductIdSet = new Set(
      dropshipRecords.map((r) => String(r.product))
    );
    const annotatedProducts = products.map((p) => ({
      ...p,
      isDropship: dropshipProductIdSet.has(String(p._id)),
    }));

    // Admin responses must never be cached: the admin panel edits stock and
    // products and re-fetches this same list right after saving, and a 60s
    // browser cache was making those edits look like they hadn't saved.
    let cacheControl = "public, max-age=120, stale-while-revalidate=600";
    if (viewer?.role === "admin") {
      cacheControl = "no-store";
    }
    res.set("Cache-Control", cacheControl);
    // Authorization must be part of the cache key — otherwise a guest's cached
    // public list could be reused for a signed-in customer.
    res.set("Vary", "Accept-Encoding, Authorization");

    res.json({
      success: true,
      count: annotatedProducts.length,
      products: annotatedProducts,
    });
  } catch {
    res.status(500).json({
      success: false,
      message: "Could not load products",
    });
  }
});

app.get("/api/products/:id", async (req, res) => {
  try {
    const product = await Product.findById(req.params.id);

    if (!product) {
      return res.status(404).json({
        success: false,
        message: "Product not found",
      });
    }

    // Annotate with isDropship so the product detail page can show the
    // "Wallet Redeem Product" badge only on non-dropship (high-margin) items.
    const dropshipRecord = await DropshipProduct.findOne({ product: product._id })
      .select("_id")
      .lean();
    const productData = product.toObject
      ? { ...product.toObject(), isDropship: Boolean(dropshipRecord) }
      : { ...product, isDropship: Boolean(dropshipRecord) };

    res.json({ success: true, product: productData });
  } catch {
    res.status(400).json({
      success: false,
      message: "Invalid product id",
    });
  }
});

app.get("/api/reviews/:productId", async (req, res) => {
  try {
    const reviews = await Review.find({
      product: req.params.productId,
    })
      .populate("user", "name")
      .sort({ createdAt: -1 });

    res.json({
      success: true,
      reviews,
    });
  } catch {
    res.status(500).json({
      success: false,
      message: "Could not load reviews",
    });
  }
});
app.post("/api/reviews", requireUser, async (req, res) => {
  try {
    const productId = String(req.body?.productId || "");
    const rating = Number(req.body?.rating);
    const review = String(req.body?.review || "").trim();

    if (!mongoose.Types.ObjectId.isValid(productId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid product",
      });
    }

    if (
      !Number.isInteger(rating) ||
      rating < 1 ||
      rating > 5
    ) {
      return res.status(400).json({
        success: false,
        message: "Rating must be between 1 and 5",
      });
    }

    if (review.length < 5) {
      return res.status(400).json({
        success: false,
        message: "Please write a longer review",
      });
    }

    const product = await Product.findById(productId);

    if (!product) {
      return res.status(404).json({
        success: false,
        message: "Product not found",
      });
    }

    const purchasedOrder = await Order.findOne({
      user: req.user.userId,
      orderStatus: "delivered",
      "items.product": productId,
    });

    if (!purchasedOrder) {
      return res.status(403).json({
        success: false,
        message: "Only customers who purchased this product can review it",
      });
    }

    const alreadyReviewed = await Review.findOne({
      user: req.user.userId,
      product: productId,
    });

    if (alreadyReviewed) {
      return res.status(409).json({
        success: false,
        message: "You have already reviewed this product",
      });
    }

    const newReview = await Review.create({
      product: productId,
      user: req.user.userId,
      order: purchasedOrder._id,
      rating,
      review,
      verifiedPurchase: true,
    });

    await updateProductRating(productId);

    const populatedReview = await Review.findById(newReview._id)
      .populate("user", "name");

    res.status(201).json({
      success: true,
      message: "Review submitted successfully",
      review: populatedReview,
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: error.message || "Could not submit review",
    });
  }
});
// ===========================
// AI SCREENSHOT EXTRACTION
// ===========================

const GEMINI_API_KEY = process.env.GEMINI_API_KEY || "";
const GEMINI_MODEL = "gemini-2.5-flash";

// Backup vision provider: any OpenAI-compatible chat-completions API (Z.ai/GLM,
// OpenAI, Groq, OpenRouter ...). Google rejects some cloud/datacenter IP ranges
// with "User location is not supported", a 400 we cannot fix from our side, so
// the extraction falls back to this provider when that happens.
const VISION_FALLBACK_API_KEY = process.env.VISION_FALLBACK_API_KEY || "";
const VISION_FALLBACK_BASE_URL = (
  process.env.VISION_FALLBACK_BASE_URL || "https://api.z.ai/api/paas/v4"
).replace(/\/+$/, "");
const VISION_FALLBACK_MODEL =
  process.env.VISION_FALLBACK_MODEL || "glm-5.3-flashx";
// auto = Gemini first then fallback, gemini = Gemini only, fallback = fallback only
const VISION_PROVIDER = String(process.env.VISION_PROVIDER || "auto").toLowerCase();

const visionFallbackConfigured = () => Boolean(VISION_FALLBACK_API_KEY);

const visionProviderOrder = () => {
  if (VISION_PROVIDER === "fallback") {
    return visionFallbackConfigured() ? ["fallback"] : [];
  }

  if (VISION_PROVIDER === "gemini") {
    return GEMINI_API_KEY ? ["gemini"] : [];
  }

  const order = [];

  if (GEMINI_API_KEY) order.push("gemini");
  if (visionFallbackConfigured()) order.push("fallback");

  return order;
};

// ===========================
// AI PROVIDER DIAGNOSTICS
// ===========================
// Reports, from the server itself, which country its outbound traffic appears
// to come from and how the Gemini API answers a minimal request. This is how
// we tell apart the two causes of "User location is not supported" (server
// region vs. project/billing) without shell access on the host.
app.get("/api/ai/provider-status", async (req, res) => {
  const result = {
    success: true,
    geminiKeySet: Boolean(GEMINI_API_KEY),
    egress: null,
    gemini: null,
  };

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);

    const ipResponse = await fetch("https://ipinfo.io/json", {
      signal: controller.signal,
    });

    clearTimeout(timer);

    const ipData = await ipResponse.json();

    result.egress = {
      ip: ipData.ip || "",
      country: ipData.country || "",
      region: ipData.region || "",
      city: ipData.city || "",
      org: ipData.org || "",
    };
  } catch (error) {
    result.egress = { error: error.message };
  }

  result.providerOrder = visionProviderOrder();
  result.fallbackConfigured = visionFallbackConfigured();

  if (GEMINI_API_KEY) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 20000);

      const geminiResponse = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-goog-api-key": GEMINI_API_KEY,
          },
          body: JSON.stringify({
            contents: [{ parts: [{ text: "Reply with the single word: ok" }] }],
            generationConfig: { maxOutputTokens: 16 },
          }),
          signal: controller.signal,
        }
      );

      clearTimeout(timer);

      const body = await geminiResponse.text();

      result.gemini = {
        status: geminiResponse.status,
        ok: geminiResponse.ok,
        reply: body.slice(0, 400),
      };
    } catch (error) {
      result.gemini = { error: error.message };
    }
  }

  if (visionFallbackConfigured()) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 20000);

      const fallbackResponse = await fetch(
        `${VISION_FALLBACK_BASE_URL}/chat/completions`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${VISION_FALLBACK_API_KEY}`,
          },
          body: JSON.stringify({
            model: VISION_FALLBACK_MODEL,
            messages: [
              { role: "user", content: "Reply with the single word: ok" },
            ],
            max_tokens: 16,
          }),
          signal: controller.signal,
        }
      );

      clearTimeout(timer);

      const body = await fallbackResponse.text();

      result.fallback = {
        model: VISION_FALLBACK_MODEL,
        status: fallbackResponse.status,
        ok: fallbackResponse.ok,
        reply: body.slice(0, 400),
      };
    } catch (error) {
      result.fallback = { error: error.message };
    }
  }

  res.set("Cache-Control", "no-store");
  res.json(result);
});

// Sends the prompt + image to Gemini and returns the raw JSON text it replied
// with. Throws on any HTTP/network failure so the caller can try the next
// configured provider.
const requestGeminiExtractionText = async (prompt, imageBuffer, mimeType) => {
  if (!GEMINI_API_KEY) {
    throw new Error("GEMINI_API_KEY is not set");
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 45000);

  let response;

  try {
    response = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": GEMINI_API_KEY,
        },
        body: JSON.stringify({
          contents: [
            {
              parts: [
                { text: prompt },
                {
                  inline_data: {
                    mime_type: mimeType,
                    data: imageBuffer.toString("base64"),
                  },
                },
              ],
            },
          ],
          generationConfig: {
            temperature: 0.2,
            maxOutputTokens: 2048,
            responseMimeType: "application/json",
          },
        }),
        signal: controller.signal,
      }
    );
  } catch (fetchError) {
    if (fetchError.name === "AbortError") {
      throw new Error("AI request timed out. Please try again.");
    }
    throw fetchError;
  } finally {
    clearTimeout(timeout);
  }

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(
      `Gemini API error (${response.status}): ${errorText.slice(0, 300)}`
    );
  }

  const data = await response.json();
  return data?.candidates?.[0]?.content?.parts?.[0]?.text || "";
};

// Same extraction through an OpenAI-compatible chat-completions endpoint, with
// the screenshot sent as a data URL.
const requestFallbackExtractionText = async (prompt, imageBuffer, mimeType) => {
  if (!VISION_FALLBACK_API_KEY) {
    throw new Error("VISION_FALLBACK_API_KEY is not set");
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 45000);

  let response;

  try {
    response = await fetch(`${VISION_FALLBACK_BASE_URL}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${VISION_FALLBACK_API_KEY}`,
      },
      body: JSON.stringify({
        model: VISION_FALLBACK_MODEL,
        messages: [
          {
            role: "user",
            content: [
              { type: "text", text: prompt },
              {
                type: "image_url",
                image_url: {
                  url: `data:${mimeType || "image/jpeg"};base64,${imageBuffer.toString(
                    "base64"
                  )}`,
                },
              },
            ],
          },
        ],
        temperature: 0.2,
        max_tokens: 2048,
      }),
      signal: controller.signal,
    });
  } catch (fetchError) {
    if (fetchError.name === "AbortError") {
      throw new Error("AI request timed out. Please try again.");
    }
    throw fetchError;
  } finally {
    clearTimeout(timeout);
  }

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(
      `Backup AI API error (${response.status}): ${errorText.slice(0, 300)}`
    );
  }

  const data = await response.json();
  const content = data?.choices?.[0]?.message?.content;

  if (Array.isArray(content)) {
    return content.map((part) => part?.text || "").join("");
  }

  return content || "";
};

// Extract product info (specs + highlights) from a product screenshot.
// Gemini is tried first, then the configured OpenAI-compatible fallback.
const extractProductFromScreenshot = async (
  imageBuffer,
  mimeType,
  contextText = ""
) => {
  const prompt = `
You are a product data extraction assistant for an e-commerce store.
Look at this product image (from Amazon, Flipkart, Myntra or any store)
and extract the product details into strict JSON with this EXACT shape:

{
  "brand": "string",
  "title": "string",
  "price": 0,
  "mrp": 0,
  "description": "string",
  "specifications": [ { "label": "string", "value": "string" } ],
  "highlights": [ "string" ]
}

${
    contextText
      ? `Known context about this product (use it to fill brand/title/specs even if the image is a packshot):\n${contextText}\n\n`
      : ""
  }
Rules:
- specifications: key-value pairs like { "label": "Hair Type", "value": "All" },
  { "label": "Scent", "value": "Rosemary Oil Shots" }, { "label": "Liquid Volume", "value": "48 Millilitres" },
  { "label": "Brand", "value": "..." }, { "label": "Number of Items", "value": "8" },
  { "label": "Net Quantity", "value": "..." }, { "label": "Item Form", "value": "Oil" }.
  Extract as many real labels/values as visible. Skip unknown ones.
- highlights: short bullet phrases like "Improves blood circulation to the scalp",
  "Deeply nourishes the scalp", "Strengthens hair follicles reducing breakage" (max 8).
- price/mrp: numeric values only (strip currency symbols). Use 0 when unknown.
- Return ONLY valid JSON. No markdown, no extra text.
`;

  const providers = visionProviderOrder();

  if (providers.length === 0) {
    throw new Error(
      "AI extraction is not configured on this server. Add GEMINI_API_KEY or VISION_FALLBACK_API_KEY to the backend environment, then restart."
    );
  }

  const failures = [];
  let text = "";

  for (const provider of providers) {
    const label = provider === "gemini" ? "Gemini" : "Backup vision model";

    try {
      text =
        provider === "gemini"
          ? await requestGeminiExtractionText(prompt, imageBuffer, mimeType)
          : await requestFallbackExtractionText(prompt, imageBuffer, mimeType);
      break;
    } catch (error) {
      console.error(`${label} extraction failed:`, error.message);
      failures.push(`${label}: ${error.message}`);
    }
  }

  if (!text) {
    throw new Error(
      failures.join(" | ").slice(0, 400) || "Could not extract product info"
    );
  }

  // Strip markdown fences if present, then parse JSON
  const cleaned = text
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/, "")
    .trim();

  let parsed;

  try {
    parsed = JSON.parse(cleaned);
  } catch {
    throw new Error(
      "AI se sahi data nahi mila. Clear / close-up screenshot try karein."
    );
  }

  // Some models return an array of detected products — pick the first/main one
  if (Array.isArray(parsed)) {
    parsed = parsed[0] && typeof parsed[0] === "object" ? parsed[0] : {};
  }

  const pick = (node, key) =>
    node && typeof node === "object" ? node[key] : undefined;

  // If brand/title/price are nested (e.g. inside .product or .data), unwrap
  let dataNode = parsed;
  if (
    !pick(dataNode, "title") &&
    typeof dataNode.product === "object"
  ) {
    dataNode = dataNode.product;
  }

  return {
    brand: String(pick(dataNode, "brand") || ""),
    title: String(pick(dataNode, "title") || ""),
    price: Number(pick(dataNode, "price")) || 0,
    mrp: Number(pick(dataNode, "mrp")) || 0,
    description: String(pick(dataNode, "description") || ""),
    specifications: Array.isArray(pick(dataNode, "specifications"))
      ? pick(dataNode, "specifications")
          .map((spec) => ({
            label: String(spec?.label || "").trim(),
            value: String(spec?.value || "").trim(),
          }))
          .filter((spec) => spec.label && spec.value)
          .slice(0, 30)
      : [],
    highlights: Array.isArray(pick(dataNode, "highlights"))
      ? pick(dataNode, "highlights")
          .map((item) => String(item).trim())
          .filter(Boolean)
          .slice(0, 15)
      : [],
  };
};

// Upload a single image buffer to Cloudinary and return the secure URL
const uploadBufferToCloudinary = (buffer) =>
  new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream(
      {
        folder: "dealroot-products",
        transformation: [
          {
            width: 800,
            height: 800,
            crop: "fill",
            gravity: "auto",
            quality: "auto",
            fetch_format: "auto",
          },
        ],
      },
      (error, result) => {
        if (error) return reject(error);
        resolve(result.secure_url);
      }
    );
    stream.end(buffer);
  });

// Pull REAL product image URLs out of raw page HTML.
// Strategy (highest priority first):
//   1. Amazon "colorImages" JSON — the actual product gallery (MAIN variant first)
//   2. og:image / twitter:image
//   3. JSON-LD Product images
//   4. Generic m.media-amazon.com/images/I/... photos (suffix stripped)
//   5. Generic src patterns (de-prioritized)
// Junk (CSS/JS/sprites/logos/promos) is filtered out.
const extractProductImagesFromHtml = (html, baseUrl) => {
  const found = [];

  const push = (url, priority) => {
    if (!url || typeof url !== "string") return;
    url = url.trim();
    if (!/^https?:\/\//i.test(url)) return;
    if (/\.(css|js|gif|svg)(\?|$)/i.test(url)) return;
    if (/sprite|sprites|logo|icon|badge|promo|banner|_CB\d/i.test(url)) return;
    const clean = url.split("?")[0];
    if (!found.some((f) => f.url === clean)) {
      found.push({ url: clean, priority });
    }
  };

  // 1) Amazon colorImages JSON — e.g.
  //    "colorImages":{"6 ml (Pack of 8)":[{"large":"...jpg","variant":"MAIN",...}]}
  const colorIndex = html.indexOf('"colorImages"');
  if (colorIndex !== -1) {
    const colon = html.indexOf(":", colorIndex + 12);
    const start = html.indexOf("{", colon);
    if (start !== -1) {
      let depth = 0;
      let end = start;
      for (; end < Math.min(html.length, start + 3000000); end++) {
        if (html[end] === "{") depth++;
        else if (html[end] === "}") {
          depth--;
          if (depth === 0) break;
        }
      }
      try {
        const parsed = JSON.parse(html.slice(start, end + 1));
        const entries = [];
        Object.values(parsed).forEach((arr) => {
          if (!Array.isArray(arr)) return;
          arr.forEach((img) => {
            if (img && typeof img === "object") {
              const large = img.large || img.hiRes || "";
              if (large) {
                entries.push({
                  url: large,
                  isMain: img.variant === "MAIN",
                });
              }
            }
          });
        });
        entries.sort((a, b) => Number(b.isMain) - Number(a.isMain));
        entries.forEach((e) => push(e.url, 10));
      } catch {
        // ignore malformed JSON
      }
    }
  }

  // 2) og:image / twitter:image
  const ogMatch = html.match(
    /<meta[^>]*property=["']og:image["'][^>]*content=["']([^"']+)["']/i
  );
  if (ogMatch) push(ogMatch[1], 6);

  const twitterMatch = html.match(
    /<meta[^>]*name=["']twitter:image["'][^>]*content=["']([^"']+)["']/i
  );
  if (twitterMatch) push(twitterMatch[1], 5);

  // 3) JSON-LD Product images
  const jsonLdBlocks =
    html.match(
      /<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi
    ) || [];

  for (const block of jsonLdBlocks) {
    const text = block.replace(/<\/?script[^>]*>/gi, "");
    try {
      const parsed = JSON.parse(text);
      const collect = (node) => {
        if (!node || typeof node !== "object") return;
        if (Array.isArray(node)) {
          node.forEach(collect);
          return;
        }
        const nodeTypes = Array.isArray(node["@type"])
          ? node["@type"]
          : [node["@type"]];

        if (nodeTypes.includes("Product") && node.image) {
          const imgs = Array.isArray(node.image)
            ? node.image
            : [node.image];
          imgs.forEach((img) => {
            const src = typeof img === "string" ? img : img?.url;
            if (src) push(src, 4);
          });
        }
        Object.values(node).forEach(collect);
      };
      collect(parsed);
    } catch {
      // ignore malformed JSON-LD
    }
  }

  // 4) Amazon media images (images/I/....jpg), suffix stripped to the base photo
  const amazonRe =
    /https:\/\/m\.media-amazon\.com\/images\/I\/[A-Za-z0-9+\-_.]+\.(?:jpg|jpeg|webp|png)/g;
  const bases = new Set();
  for (const m of html.match(amazonRe) || []) {
    const base = m.replace(
      /\._[A-Z0-9_,-]+_\.(jpg|jpeg|webp|png)$/i,
      ".$1"
    );
    if (!/\.(css|js|gif)(\?|$)/i.test(base)) bases.add(base);
  }
  [...bases].slice(0, 10).forEach((b) => push(b, 3));

  // 5) Flipkart product images — rukminim1/rukminim2 CDN
  const flipkartRe =
    /https:\/\/rukminim[12]\.flikart\.com\/[^"']+\.(?:jpg|jpeg|webp|png)/gi;
  for (const m of html.match(flipkartRe) || []) {
    push(m, 3);
  }

  // 6) Flipkart JSON data — look for image URLs inside "imageUrl" or "productImages"
  const fkImgMatches =
    html.match(/"(?:image_?Url|productImage|imgUrl)":\s*"(https?:\/\/[^"']+)"/gi) || [];
  for (const m of fkImgMatches) {
    const url = m.match(/"(https?:\/\/[^"']+)"/)?.[1];
    if (url) push(url, 3);
  }

  // 7) Generic src patterns (large/product/image keywords) as last resort.
  // NOTE: srcset is deliberately excluded — it contains comma-separated URLs
  // with size descriptors that would produce malformed URLs.
  const srcMatches =
    html.match(
      /(?:data-src|src)=["'](https?:\/\/[^"']*(?:large|product|image)[^"']*\.(?:jpg|jpeg|png|webp))["']/gi
    ) || [];

  srcMatches.slice(0, 8).forEach((match) => {
    const url = match.match(/["']([^"']+)["']/)?.[1];
    if (url) push(url, 2);
  });

  return found
    .map((f) => {
      try {
        return { url: new URL(f.url, baseUrl).href, priority: f.priority };
      } catch {
        return f;
      }
    })
    .filter((f, index, array) => array.findIndex((x) => x.url === f.url) === index)
    .sort((a, b) => b.priority - a.priority)
    .slice(0, 10)
    .map((f) => f.url);
};

// FirstCry renders its product gallery via JavaScript, so the raw HTML only
// contains the og:image. Its CDN stores every gallery shot as
//   https://cdn.fcglcdn.com/brainbees/images/products/zoom/{slug}-{productId}{letter}.jpg
// where {letter} runs a, b, c, ... Probe those URLs (cheap Range requests) and
// return the ones that actually exist.
const extractFirstCryGalleryImages = async (html, baseUrl) => {
  const ogMatch = html.match(
    /<meta[^>]*property=["']og:image["'][^>]*content=["']([^"']+)["']/i
  );
  const ogUrl = ogMatch?.[1];

  if (!ogUrl || !/cdn\.fcglcdn\.com\/[^"']*\/products\/zoom\//i.test(ogUrl)) {
    return [];
  }

  let base;
  try {
    const parsed = new URL(ogUrl, baseUrl);
    const filename = parsed.pathname.split("/").pop() || "";
    // "...-1560634zzsq.jpg" -> strip the size marker + extension
    const stripped = filename.replace(
      /(?:zzsq|zz|zoom)?\.(?:jpe?g|png|webp)$/i,
      ""
    );
    base =
      parsed.origin +
      parsed.pathname.slice(0, parsed.pathname.length - filename.length) +
      stripped;
  } catch {
    return [];
  }

  const found = [];
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);

  try {
    for (const letter of "abcdefghij".split("")) {
      const url = base + letter + ".jpg";
      try {
        const res = await fetch(url, {
          headers: { "User-Agent": UA, Range: "bytes=0-1023" },
          signal: controller.signal,
        });
        if (!res.ok) break; // gallery letters are contiguous — stop at first miss
        const type = res.headers.get("content-type") || "";
        if (!/^image\//i.test(type)) break;
        found.push(url);
      } catch {
        break;
      }
    }
  } finally {
    clearTimeout(timeout);
  }

  return found;
};

app.post(
  "/api/products/extract-info",
  requireAdmin,
  upload.single("image"),
  async (req, res) => {
    try {
      if (visionProviderOrder().length === 0) {
        return res.status(503).json({
          success: false,
          message:
            "No AI vision provider is configured. Add GEMINI_API_KEY or VISION_FALLBACK_API_KEY to the backend environment, then restart.",
        });
      }

      if (!req.file) {
        return res.status(400).json({
          success: false,
          message: "Please choose a screenshot image",
        });
      }

      const info = await extractProductFromScreenshot(
        req.file.buffer,
        req.file.mimetype || "image/png"
      );

      // Also keep the screenshot itself as a product image candidate
      let screenshotUrl = "";

      try {
        screenshotUrl = await uploadBufferToCloudinary(req.file.buffer);
      } catch {
        screenshotUrl = "";
      }

      res.json({
        success: true,
        info,
        images: screenshotUrl ? [screenshotUrl] : [],
      });
    } catch (error) {
      console.error("AI extraction failed:", error.message);
      res.status(500).json({
        success: false,
        message: error.message || "Could not extract product info",
      });
    }
  }
);

app.post(
  "/api/products/extract-from-link",
  requireAdmin,
  async (req, res) => {
    try {
      if (visionProviderOrder().length === 0) {
        return res.status(503).json({
          success: false,
          message:
            "No AI vision provider is configured. Add GEMINI_API_KEY or VISION_FALLBACK_API_KEY to the backend environment, then restart.",
        });
      }

      const url = String(req.body?.url || "").trim();

      if (!/^https?:\/\//i.test(url)) {
        return res.status(400).json({
          success: false,
          message: "Valid product link paste karein (https://...)",
        });
      }

      // Try multiple User-Agent strings — Amazon/Flipkart aggressively
      // block the same UA after a few requests, so we rotate.
      const USER_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) Gecko/20100101 Firefox/131.0",
      ];

      let pageResponse = null;
      let html = "";

      // Attempt up to 3 times with different UAs.
      for (let attempt = 0; attempt < 3; attempt++) {
        const ua = USER_AGENTS[attempt % USER_AGENTS.length];
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 45000);

        try {
          pageResponse = await fetch(url, {
            headers: {
              "User-Agent": ua,
              Accept:
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
              "Accept-Language": "en-IN,en;q=0.9,hi;q=0.8",
              "Accept-Encoding": "gzip, deflate, br",
              "Cache-Control": "no-cache",
              Pragma: "no-cache",
              "Sec-Fetch-Dest": "document",
              "Sec-Fetch-Mode": "navigate",
              "Sec-Fetch-Site": "none",
              "Sec-Fetch-User": "?1",
              "Upgrade-Insecure-Requests": "1",
            },
            redirect: "follow",
            signal: controller.signal,
          });
          clearTimeout(timeout);

          if (pageResponse.ok) {
            html = (await pageResponse.text()).slice(0, 3000000);
            // Accept pages with at least some meaningful content.
            if (html.trim().length >= 1500) break;
          }
        } catch (fetchError) {
          clearTimeout(timeout);
          if (fetchError.name === "AbortError" && attempt === 2) {
            throw new Error(
              "Page load nahi ho paya (timeout). Link check karein ya screenshot method use karein."
            );
          }
        }
      }

      if (!pageResponse || !pageResponse.ok) {
        const status = pageResponse?.status || 0;
        const blocked = status === 403 || status === 429 || status === 503;
        throw new Error(
          blocked
            ? `Store ne automated access block kar diya (HTTP ${status}). ` +
              "👉 Screenshot wala option use karein — product ka screenshot upload karein aur AI automatically sab details nikaal lega."
            : `Page load nahi ho paya (HTTP ${status}). Link check karein ya screenshot method try karein.`
        );
      }

      if (html.trim().length < 1500) {
        throw new Error(
          "Page bot-protected hai ya images JS se load hoti hain. " +
          "👉 Screenshot wala option use karein — product ka screenshot upload karein."
        );
      }
      const pageImages = [
        ...new Set([
          ...extractProductImagesFromHtml(html, url),
          ...(await extractFirstCryGalleryImages(html, url)),
        ]),
      ];

      // Pull page title / meta description as extra context for the AI
      const titleMatch = html.match(
        /<title[^>]*>([^<]+)<\/title>/i
      );
      const descMatch = html.match(
        /<meta[^>]*name=["']description["'][^>]*content=["']([^"']+)["']/i
      );

      // Try to grab the price from HTML / JSON-LD so AI doesn't return 0.
      let priceHint = "";
      const pricePatterns = [
        /"offers":\s*{[^}]*"price":\s*"?([0-9,.]+)"?/i,
        /"priceToPay":\s*{\s*"price":\s*([0-9.]+)/i,
        /"priceAmount":\s*"?([0-9,.]+)"?/i,
      ];
      for (const pattern of pricePatterns) {
        const match = html.match(pattern);
        if (match?.[1]) {
          const value = String(match[1]).replace(/,/g, "");
          if (Number(value) > 0) {
            priceHint = `Price: Rs ${value}`;
            break;
          }
        }
      }

      const contextText = [
        titleMatch?.[1],
        descMatch?.[1],
        priceHint,
      ]
        .filter(Boolean)
        .map((s) => s.trim())
        .filter((s) => s.length > 3)
        .join("\n")
        .slice(0, 1000);

      if (pageImages.length === 0) {
        return res.status(400).json({
          success: false,
          message:
            "Link se product images nahi milin. Ye platform images JS se load karta hai. " +
            "👉 Screenshot wala option use karein — product ka screenshot upload karein aur AI sab nikaal lega.",
        });
      }

      // Download the main product image and run the same vision extraction
      const mainImage = pageImages[0];
      const imageController = new AbortController();
      const imageTimeout = setTimeout(
        () => imageController.abort(),
        30000
      );

      let imageResponse;

      try {
        imageResponse = await fetch(mainImage, {
          headers: {
            "User-Agent":
              "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
          },
          signal: imageController.signal,
        });
      } catch {
        throw new Error("Product image download nahi ho payi. Screenshot wala option try karein.");
      } finally {
        clearTimeout(imageTimeout);
      }

      const imageBuffer = Buffer.from(await imageResponse.arrayBuffer());
      const mimeType =
        imageResponse.headers.get("content-type") || "image/jpeg";

      const info = await extractProductFromScreenshot(
        imageBuffer,
        mimeType,
        contextText
      );

      // Upload the extracted product photos to Cloudinary so the storefront
      // can use them directly. The main image is guaranteed to be a real
      // photo (the vision model just used it), so it is always uploaded even
      // when the stricter size/content-type checks would reject it.
      const uploadedImages = [];

      const pushUploaded = (url) => {
        if (url && !uploadedImages.includes(url)) {
          uploadedImages.push(url);
        }
      };

      const looksLikeImageUrl = (type, url) =>
        /^image\//i.test(type) ||
        (/\/(jpe?g|png|webp|gif)$/i.test(url) &&
          (type === "" || /^(image\/|application\/octet-stream)/i.test(type)));

      if (imageBuffer.length > 5000 && looksLikeImageUrl(mimeType, mainImage)) {
        try {
          pushUploaded(await uploadBufferToCloudinary(imageBuffer));
        } catch (error) {
          console.error(
            "Main image Cloudinary upload failed:",
            error.message
          );
        }
      }

      for (const imgUrl of pageImages.slice(0, 5)) {
        if (imgUrl === mainImage) continue;

        const controller2 = new AbortController();
        const timeout2 = setTimeout(() => controller2.abort(), 20000);

        try {
          const response2 = await fetch(imgUrl, {
            headers: {
              "User-Agent":
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
            },
            signal: controller2.signal,
          });

          const buffer2 = Buffer.from(await response2.arrayBuffer());
          const type2 = response2.headers.get("content-type") || "";

          if (buffer2.length > 10000 && looksLikeImageUrl(type2, imgUrl)) {
            try {
              const secureUrl = await uploadBufferToCloudinary(buffer2);
              if (secureUrl) pushUploaded(secureUrl);
            } catch (error) {
              console.error(
                "Product image Cloudinary upload failed:",
                error.message
              );
            }
          }
        } catch (error) {
          console.error("Product image download failed:", error.message);
        } finally {
          clearTimeout(timeout2);
        }
      }

      // Fallback: if nothing could be uploaded to Cloudinary (e.g. quota or
      // datacenter IP blocked by the CDN), still hand back the original CDN
      // image URLs so the admin can review and save them.
      const images =
        uploadedImages.length > 0
          ? uploadedImages
          : pageImages.slice(0, 5);

      res.json({
        success: true,
        info,
        images,
      });
    } catch (error) {
      console.error("Link extraction failed:", error.message);
      res.status(500).json({
        success: false,
        message: error.message || "Could not extract from link",
      });
    }
  }
);

app.post(
  "/api/upload",
  requireAdmin,
  upload.array("images", 10),
  async (req, res) => {
    try {
      if (
        !process.env.CLOUDINARY_CLOUD_NAME ||
        !process.env.CLOUDINARY_API_KEY ||
        !process.env.CLOUDINARY_API_SECRET
      ) {
        return res.status(500).json({
          success: false,
          message:
            "Cloudinary is not configured on this server. Add CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET to the server environment (Render dashboard > Environment), then restart.",
        });
      }

      if (!req.files || req.files.length === 0) {
        return res.status(400).json({
          success: false,
          message: "No images selected",
        });
      }

     const uploadedImages = [];

for (const file of req.files) {
  const result = await new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream(
      {
        folder: "dealroot-products",
        transformation: [
          {
            width: 800,
            height: 800,
            crop: "fill",
            gravity: "auto",
            quality: "auto",
            fetch_format: "auto",
          },
        ],
      },
      (error, result) => {
        if (error) return reject(error);
        resolve(result);
      }
    );

    stream.end(file.buffer);
  });

  uploadedImages.push(result.secure_url);
}

      res.json({
        success: true,
        images: uploadedImages,
      });
    } catch (err) {
  console.error("UPLOAD ERROR:", err);

  res.status(500).json({
    success: false,
    message: err.message,
  });
}
  }
);

// ===========================
// BANNER APIS
// ===========================

// Create Banner
app.post("/api/banners", requireAdmin, async (req, res) => {
  try {
    const {
      title,
      subtitle,
      couponCode,
      buttonText,
      buttonLink,
      image,
      active,
    } = req.body;

    const banner = await Banner.create({
      title: title || "Offer Banner",
      subtitle,
      couponCode,
      buttonText,
      buttonLink,
      image,
      active,
    });

    res.status(201).json({
      success: true,
      banner,
      message: "Banner created successfully",
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      message: err.message,
    });
  }
});

// Get All Banners
app.get("/api/banners", async (req, res) => {
  try {
    const banners = await Banner.find().sort({
      createdAt: -1,
    });

    res.json({
      success: true,
      banners,
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      message: err.message,
    });
  }
});
// Get Active Banner
app.get("/api/banners/active", async (req, res) => {
  try {
    const banners = await Banner.find({
      active: true,
    })
      .select("title subtitle couponCode buttonText buttonLink image active")
      .sort({ createdAt: -1 })
      .lean();

    // Cache active banners for 5 minutes — they change rarely.
    res.set("Cache-Control", "public, max-age=300, stale-while-revalidate=900");

    res.json({
      success: true,
      banners,
      // Backward-compatible: single banner = first active one
      banner: banners[0] || null,
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      message: err.message,
    });
  }
});

// Update Banner
app.put("/api/banners/:id", requireAdmin, async (req, res) => {
  try {
    const banner = await Banner.findByIdAndUpdate(
      req.params.id,
      req.body,
      {
        new: true,
        runValidators: true,
      }
    );

    if (!banner) {
      return res.status(404).json({
        success: false,
        message: "Banner not found",
      });
    }

    res.json({
      success: true,
      message: "Banner updated successfully",
      banner,
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      message: err.message,
    });
  }
});

// Delete Banner
app.delete("/api/banners/:id", requireAdmin, async (req, res) => {
  try {
    const banner = await Banner.findByIdAndDelete(req.params.id);

    if (!banner) {
      return res.status(404).json({
        success: false,
        message: "Banner not found",
      });
    }

    res.json({
      success: true,
      message: "Banner deleted successfully",
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      message: err.message,
    });
  }
});


app.post("/api/coupons", requireAdmin, async (req, res) => {
  try {
    const {
      code,
      discountType,
      discountValue,
      minimumOrder,
      maximumDiscount,
      paymentModes,
      expiryDate,
      assignedUserEmail,
      referralBonus,
      maxUses,
    } = req.body;

    if (!code || !discountValue) {
      return res.status(400).json({
        success: false,
        message: "Coupon code and discount are required",
      });
    }

    const exists = await Coupon.findOne({
      code: code.toUpperCase(),
    });

    if (exists) {
      return res.status(400).json({
        success: false,
        message: "Coupon already exists",
      });
    }

    const cleanAssignedEmail = String(assignedUserEmail || "")
      .trim()
      .toLowerCase();

    if (cleanAssignedEmail) {
      const ownerExists = await User.findOne({ email: cleanAssignedEmail });

      if (!ownerExists) {
        return res.status(400).json({
          success: false,
          message: `No registered customer found with email ${cleanAssignedEmail}`,
        });
      }
    }

    // Which payment methods this coupon works with: "cod" / "prepaid" /
    // both. Anything unrecognised (or missing) means "both", so old API
    // callers and older coupon data keep working unchanged.
    const requestedModes = Array.isArray(paymentModes)
      ? paymentModes
          .map((mode) => String(mode || "").trim().toLowerCase())
          .filter((mode) => mode === "cod" || mode === "prepaid")
      : [];
    const cleanPaymentModes = [...new Set(requestedModes)];

    if (cleanPaymentModes.length === 0) {
      return res.status(400).json({
        success: false,
        message:
          "Please choose at least one payment method: COD, prepaid (online) or both",
      });
    }

    const coupon = await Coupon.create({
      code: code.toUpperCase(),
      discountType,
      discountValue,
      minimumOrder,
      maximumDiscount,
      paymentModes: cleanPaymentModes,
      expiryDate,
      assignedUserEmail: cleanAssignedEmail,
      referralBonus: cleanAssignedEmail ? Number(referralBonus) || 0 : 0,
      maxUses: maxUses !== undefined ? Number(maxUses) : null,
    });

    res.status(201).json({
      success: true,
      message: "Coupon created successfully",
      coupon,
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      message: err.message,
    });
  }
});

// Admin: the courier company's rate per delivered order. Every delivered
// order in the sales report is costed at this rate unless that order has its
// own override. Independent of the delivery fee customers are charged.
app.put("/api/admin/courier-cost", requireAdmin, async (req, res) => {
  try {
    const courierCostPerOrder = Number(req.body?.courierCostPerOrder);

    if (
      !Number.isInteger(courierCostPerOrder) ||
      courierCostPerOrder < 0 ||
      courierCostPerOrder > 1000
    ) {
      throw new Error(
        "Courier cost must be a whole number between ₹0 and ₹1000"
      );
    }

    const saved = await StoreSettings.findOneAndUpdate(
      { key: STORE_SETTINGS_KEY },
      { $set: { courierCostPerOrder } },
      { new: true, upsert: true, runValidators: true }
    );

    res.json({
      success: true,
      message: `Courier cost updated to ₹${saved.courierCostPerOrder} per order`,
      courierCostPerOrder: saved.courierCostPerOrder,
    });
  } catch (error) {
    res.status(400).json({
      success: false,
      message: error.message || "Could not save the courier cost",
    });
  }
});

app.put("/api/admin/store-settings", requireAdmin, async (req, res) => {
  try {
    const wantsFreeDelivery = req.body?.freeDelivery === true;
    const hasFee = req.body?.deliveryFee !== undefined;

    if (!wantsFreeDelivery && !hasFee) {
      throw new Error("Nothing to update — send freeDelivery or deliveryFee");
    }

    let update = {};

    if (wantsFreeDelivery) {
      update = { freeDelivery: true };
    } else {
      const deliveryFee = Number(req.body?.deliveryFee);

      if (
        !Number.isInteger(deliveryFee) ||
        deliveryFee < 1 ||
        deliveryFee > 1000
      ) {
        throw new Error(
          "Delivery charge must be a whole number between ₹1 and ₹1000, or turn on free delivery"
        );
      }

      update = { freeDelivery: false, deliveryFee };
    }

    const saved = await StoreSettings.findOneAndUpdate(
      { key: STORE_SETTINGS_KEY },
      { $set: update },
      { new: true, upsert: true, runValidators: true }
    );

    const settings = await getStoreSettings();

    res.json({
      success: true,
      message: settings.freeDelivery
        ? "Free delivery is ON — no delivery charge on any order"
        : `Delivery charge updated to ₹${settings.deliveryFee}`,
      deliveryFee: settings.deliveryFee,
      freeDelivery: settings.freeDelivery,
      freeDeliveryThreshold: FREE_DELIVERY_THRESHOLD,
    });
  } catch (error) {
    console.error("Store settings update failed:", error.message);

    res.status(error.statusCode || 400).json({
      success: false,
      message: error.message || "Could not save the delivery charge",
    });
  }
});

// Shared by the sales-stats and manual-entry endpoints: "all" (default) |
// "7d" | "30d" | "1y" → a cutoff date (or null for everything).
const salesRangeSince = (rangeValue) => {
  const range = String(rangeValue || "all").toLowerCase();
  const RANGE_DAYS = { "7d": 7, "30d": 30, "1y": 365 };
  const days = RANGE_DAYS[range] || null;

  return days ? new Date(Date.now() - days * 24 * 60 * 60 * 1000) : null;
};

// Admin-only: manual offline sales / extra expense entries for the Sales tab.
app.get("/api/admin/sales-entries", requireAdmin, async (req, res) => {
  try {
    const since = salesRangeSince(req.query.range);
    const query = since ? { date: { $gte: since } } : {};

    const entries = await SalesEntry.find(query).sort({ date: -1, createdAt: -1 });

    res.json({ success: true, entries });
  } catch (error) {
    console.error("Sales entries load failed:", error.message);
    res.status(500).json({
      success: false,
      message: "Could not load entries",
    });
  }
});

app.post("/api/admin/sales-entries", requireAdmin, async (req, res) => {
  try {
    const type = String(req.body?.type || "").toLowerCase();
    const amount = Number(req.body?.amount);

    if (!["income", "expense"].includes(type)) {
      return res.status(400).json({
        success: false,
        message: "Pick whether this is an offline sale or an expense",
      });
    }

    if (!Number.isFinite(amount) || amount <= 0) {
      return res.status(400).json({
        success: false,
        message: "Amount must be greater than zero",
      });
    }

    const rawDate = req.body?.date ? new Date(req.body.date) : new Date();

    const entry = await SalesEntry.create({
      type,
      amount: Math.round(amount * 100) / 100,
      note: String(req.body?.note || "").trim().slice(0, 300),
      date: Number.isNaN(rawDate.getTime()) ? new Date() : rawDate,
    });

    res.status(201).json({
      success: true,
      entry,
      message: type === "income" ? "Offline sale added" : "Expense added",
    });
  } catch (error) {
    console.error("Sales entry create failed:", error.message);
    res.status(500).json({
      success: false,
      message: "Could not save this entry",
    });
  }
});

app.delete("/api/admin/sales-entries/:id", requireAdmin, async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ success: false, message: "Invalid entry" });
    }

    const deleted = await SalesEntry.findByIdAndDelete(req.params.id);

    if (!deleted) {
      return res.status(404).json({ success: false, message: "Entry not found" });
    }

    res.json({ success: true, message: "Entry deleted" });
  } catch (error) {
    console.error("Sales entry delete failed:", error.message);
    res.status(500).json({
      success: false,
      message: "Could not delete this entry",
    });
  }
});

// Admin-only: Sales statistics endpoint

// AI Business Centre v1: admin-only aggregate business data. No autonomous writes.
const startBusinessAgentScheduler = require("./utils/businessAgent").mountBusinessAgent({ app, requireAdmin, Order, Product });

// Read-only aggregate tracking health, with no token, customer identity or fake events.
app.get("/api/admin/purchase-tracking", requireAdmin, async (req, res) => {
  res.set("Cache-Control", "no-store");
  try {
    const config = getMetaCapiConfig();
    const since = new Date(Date.now() - 7 * 86400000);
    const base = { metaPurchaseEligibleAt: { $gte: since, $lte: new Date() } };
    const [queued, acknowledged, attemptedNotAcknowledged, awaitingAttempt] = await Promise.all([
      Order.countDocuments(base).maxTimeMS(10000),
      Order.countDocuments({ ...base, metaPurchaseSentAt: { $type: "date" } }).maxTimeMS(10000),
      Order.countDocuments({ ...base, metaPurchaseSentAt: null, metaPurchaseAttempts: { $gt: 0 } }).maxTimeMS(10000),
      Order.countDocuments({ ...base, metaPurchaseSentAt: null, metaPurchaseAttempts: 0 }).maxTimeMS(10000)
    ]);
    return res.json({ success: true, since, configured: config.enabled, testMode: Boolean(config.testEventCode), queued, acknowledged, attemptedNotAcknowledged, awaitingAttempt });
  } catch (e) {
    return res.status(500).json({ success: false, message: "Tracking diagnostics unavailable" });
  }
});

app.get("/api/admin/business-centre", requireAdmin, async (req, res) => {
  res.set("Cache-Control", "no-store");
  try {
    const now = new Date();
    const since = new Date(+now - 7 * 86400000);
    const [orderGroups, inventoryGroups, lowStock, settings] = await Promise.all([
      Order.aggregate([
        { $match: { createdAt: { $gte: since, $lte: now } } },
        { $group: {
          _id: { orderStatus: "$orderStatus", paymentStatus: "$paymentStatus" },
          count: { $sum: 1 },
          orderValue: { $sum: { $ifNull: ["$totalAmount", 0] } },
          walletUsed: { $sum: { $ifNull: ["$walletUsed", 0] } }
        } }
      ]).option({ maxTimeMS: 10000 }),
      Product.aggregate([
        { $group: {
          _id: null, total: { $sum: 1 },
          outOfStock: { $sum: { $cond: [{ $lte: ["$stock", 0] }, 1, 0] } },
          lowStock: { $sum: { $cond: [{ $and: [{ $gt: ["$stock", 0] }, { $lte: ["$stock", 3] }] }, 1, 0] } }
        } }
      ]).option({ maxTimeMS: 10000 }),
      Product.find({ stock: { $lte: 3 } }).select("title brand stock price").sort({ stock: 1, _id: 1 }).limit(15).maxTimeMS(10000).lean(),
      getStoreSettings()
    ]);
    const sum = (groups, key) => groups.reduce((n, row) => n + (Number(row[key]) || 0), 0);
    const delivered = orderGroups.filter(row => ["delivered", "completed"].includes(row._id.orderStatus));
    const paidDelivered = delivered.filter(row => row._id.paymentStatus === "paid");
    const paid = orderGroups.filter(row => row._id.paymentStatus === "paid" && !["cancelled","returned","not_delivered"].includes(row._id.orderStatus));
    const inventory = inventoryGroups[0] || { total: 0, outOfStock: 0, lowStock: 0 };
    const recommendations = [];
    if (inventory.outOfStock > 0) recommendations.push({ agent: "inventory", priority: "high", title: "Review out-of-stock listings", detail: "Check any active promotions against available inventory. No ads changed." });
    if (inventory.lowStock > 0) recommendations.push({ agent: "inventory", priority: "medium", title: "Review low-stock products", detail: "Avoid promoting quantities that cannot be fulfilled." });
    if (sum(paid, "count") === 0) recommendations.push({ agent: "sales", priority: "high", title: "Check checkout and payment tracking", detail: "No eligible paid order records in the selected creation-date window; confirm payments and funnel data." });
    recommendations.push({ agent: "finance", priority: "high", title: "Complete product cost data", detail: "Net profit cannot be verified without COGS, courier, payment, taxes, returns and advertising costs." });
    res.json({ success: true, generatedAt: now.toISOString(), since: since.toISOString(), mode: "read_only",
      orders: { created: sum(orderGroups,"count"), paid: sum(paid,"count"), delivered: sum(delivered,"count"), paidDelivered: sum(paidDelivered,"count"), paidOrderValue: roundMoney(sum(paid,"orderValue")), paidOrderValueLessWallet: roundMoney(sum(paid,"orderValue") - sum(paid,"walletUsed")), statusGroups: orderGroups },
      inventory: { total: inventory.total, outOfStock: inventory.outOfStock, lowStock: inventory.lowStock, alerts: lowStock },
      settings: { deliveryFee: settings.deliveryFee, freeDeliveryThreshold: settings.freeDeliveryThreshold, configuredCourierCost: settings.courierCostPerOrder },
      recommendations, missing: ["Actual ad spend", "Per-item purchase costs", "Confirmed net profit", "Live funnel analytics"], autonomousActionsEnabled: false
    });
  } catch (error) {
    console.error("Business centre read failed:", error.message);
    res.status(500).json({ success: false, message: "Business data unavailable" });
  }
});

app.get("/api/admin/sales-stats", requireAdmin, async (req, res) => {
  try {
    // "all" (default) | "7d" | "30d" | "1y"
    const range = String(req.query.range || "all").toLowerCase();

    const since = salesRangeSince(range);

    // Get delivered/completed orders inside the selected window
    const orderQuery = { orderStatus: { $in: ["delivered", "completed"] } };

    if (since) {
      orderQuery.createdAt = { $gte: since };
    }

    const orders = await Order.find(orderQuery).sort({ createdAt: -1 });



    // Calculate total sales

    let totalSales = 0;

    let totalProfit = 0;

    let totalDeliveryFees = 0;

    let totalWalletCashbackUsed = 0;

    let totalRazorpayFees = 0;

    let orderCount = 0;



    // Get store settings for delivery fee and thresholds

    const storeSettings = await getStoreSettings();

    const courierCostPerOrder = storeSettings.courierCostPerOrder;

    const freeDeliveryThreshold = FREE_DELIVERY_THRESHOLD;



    orders.forEach(order => {
      const orderRevenue = order.totalAmount || 0;
      // What the courier company charges the store: the admin-set rate per
      // order, unless this order has its own override. The delivery fee the
      // customer pays is deliberately NOT used as a cost.
      const deliveryFee =
        order.deliveryCost === null || order.deliveryCost === undefined
          ? courierCostPerOrder
          : order.deliveryCost;
      // Cashback only costs the store when the customer actually spends it
      // from their wallet on an order. Adding it to a wallet (or a coupon
      // promising it) is not an expense by itself.
      const walletUsed = Math.max(order.walletUsed || 0, 0);
      const moneyReceived = Math.max(orderRevenue - walletUsed, 0);

      // Razorpay only charges the part actually paid online: the full amount
      // for prepaid orders, and just the prepaid delivery charge for COD.
      const onlinePaid =
        order.paymentMethod === "razorpay"
          ? moneyReceived
          : order.deliveryChargePaid
            ? Math.max(order.deliveryChargeAmount || 0, 0)
            : 0;

      const razorpayFee = Math.round(onlinePaid * 0.02);

      // Profit = money the customer actually paid (order total minus wallet
      // cashback spent on it) - delivery charge - Razorpay fee.
      const orderProfit = moneyReceived - deliveryFee - razorpayFee;

      totalSales += orderRevenue;
      totalProfit += orderProfit;
      totalDeliveryFees += deliveryFee;
      totalWalletCashbackUsed += walletUsed;
      totalRazorpayFees += razorpayFee;
      orderCount++;
    });

    totalWalletCashbackUsed = roundMoney(totalWalletCashbackUsed);

    // Cashback that only sits in a wallet is not a cost (above), but money the
    // admin takes BACK out of a wallet is a recovery: it returns to profit.
    // Cap it at the cashback actually credited to wallets, so a deduction can
    // never invent profit that was never given away.
    const cashbackQuery = {
      status: "approved",
      type: { $in: ["cashback", "admin"] },
    };

    if (since) {
      cashbackQuery.createdAt = { $gte: since };
    }

    const cashbackTxns = await WalletTransaction.find(cashbackQuery)
      .select("amount")
      .lean();

    let totalCashbackCredited = 0;
    let totalCashbackDeducted = 0;

    cashbackTxns.forEach((txn) => {
      const amount = txn.amount || 0;

      if (amount > 0) {
        totalCashbackCredited += amount;
      } else {
        totalCashbackDeducted += Math.abs(amount);
      }
    });

    const totalCashbackRecovered = roundMoney(
      Math.min(roundMoney(totalCashbackDeducted), roundMoney(totalCashbackCredited))
    );

    totalProfit = roundMoney(totalProfit + totalCashbackRecovered);

    // ---- Sales trend + top products for the dashboard charts ----
    const dayKey = (date) => date.toISOString().slice(0, 10);
    const monthKey = (date) => date.toISOString().slice(0, 7);
    const useMonthly = range === "1y" || range === "all";

    const timelineMap = new Map();

    if (useMonthly) {
      for (let i = 11; i >= 0; i--) {
        const d = new Date();
        d.setDate(1);
        d.setMonth(d.getMonth() - i);
        timelineMap.set(monthKey(d), {
          key: monthKey(d),
          label: d.toLocaleDateString("en-IN", { month: "short", year: "2-digit" }),
          sales: 0,
          profit: 0,
          orders: 0,
        });
      }
    } else {
      const totalDays = range === "30d" ? 30 : 7;

      for (let i = totalDays - 1; i >= 0; i--) {
        const d = new Date();
        d.setHours(0, 0, 0, 0);
        d.setDate(d.getDate() - i);
        timelineMap.set(dayKey(d), {
          key: dayKey(d),
          label: d.toLocaleDateString("en-IN", { day: "numeric", month: "short" }),
          sales: 0,
          profit: 0,
          orders: 0,
        });
      }
    }

    const productTotals = new Map();

    orders.forEach((order) => {
      const created = new Date(order.createdAt);
      const key = useMonthly ? monthKey(created) : dayKey(created);
      const bucket = timelineMap.get(key);

      if (bucket) {
        bucket.sales += order.totalAmount || 0;
        bucket.orders += 1;
      }

      (order.items || []).forEach((item) => {
        if (!item || item.freeGift) return;

        const productId = String(item.product || item.title || "");
        const entry = productTotals.get(productId) || {
          title: item.title || "Product",
          brand: item.brand || "",
          image: (item.images && item.images[0]) || "",
          qty: 0,
          revenue: 0,
        };

        entry.qty += Number(item.quantity) || 0;
        entry.revenue +=
          Number(item.subtotal) || Number(item.price) * Number(item.quantity) || 0;

        productTotals.set(productId, entry);
      });
    });

    const timeline = [...timelineMap.values()];

    const topProducts = [...productTotals.values()]
      .sort((a, b) => b.qty - a.qty || b.revenue - a.revenue)
      .slice(0, 5)
      .map((product) => ({
        ...product,
        revenue: Math.round(product.revenue),
      }));

    // Manual offline sales / extra expenses inside the same window.
    const entryQuery = since ? { date: { $gte: since } } : {};
    const manualEntries = await SalesEntry.find(entryQuery);

    let offlineIncome = 0;
    let extraExpenses = 0;

    manualEntries.forEach((entry) => {
      if (entry.type === "income") {
        offlineIncome += entry.amount || 0;
      } else {
        extraExpenses += entry.amount || 0;
      }
    });

    // Calculate average order value
    const avgOrderValue = orderCount > 0 ? Math.round(totalSales / orderCount) : 0;

    res.json({
      success: true,
      stats: {
        totalOrders: orderCount,
        totalSales: totalSales,
        totalProfit: totalProfit,
        totalDeliveryFees: totalDeliveryFees,
        totalCashbackGiven: totalWalletCashbackUsed,
        totalCashbackRecovered: totalCashbackRecovered,
        courierCostPerOrder: courierCostPerOrder,
        totalRazorpayFees: totalRazorpayFees,
        offlineIncome: offlineIncome,
        extraExpenses: extraExpenses,
        // Online profit + offline sales income − manual expenses
        netProfit: totalProfit + offlineIncome - extraExpenses,
        timeline: timeline,
        topProducts: topProducts,
        avgOrderValue: avgOrderValue,
        razorPayDeductionRate: 2, // 2%
        freeDeliveryThreshold: freeDeliveryThreshold,
        range,
        since: since ? since.toISOString() : null
      }
    });
  } catch (error) {
    console.error("Sales stats error:", error.message);
    res.status(500).json({
      success: false,
      message: "Could not fetch sales statistics"
    });
  }
});

// Admin-only: carries assignedUserEmail (PII) so this list is no longer public.
app.get("/api/coupons", requireAdmin, async (req, res) => {
  const coupons = await Coupon.find().sort({
    createdAt: -1,
  });

  res.json({
    success: true,
    coupons,
  });
});

// ===================== WALLET / CUSTOMER LIST (admin) =====================
// List every registered customer with their wallet balance and order
// history, so the admin can decide who to top up and by how much.
app.get("/api/admin/users", requireAdmin, async (req, res) => {
  try {
    const users = await User.aggregate([
      {
        $lookup: {
          from: "orders",
          localField: "_id",
          foreignField: "user",
          as: "orders",
        },
      },
      {
        $project: {
          name: 1,
          email: 1,
          phone: 1,
          // Their last-used delivery details, kept here so the admin's
          // "create an order for a customer" form can autofill them.
          address: 1,
          state: 1,
          city: 1,
          pincode: 1,
          walletBalance: { $ifNull: ["$walletBalance", 0] },
          referralCode: { $ifNull: ["$referralCode", ""] },
          referredByCode: { $ifNull: ["$referredByCode", ""] },
          instagram: { $ifNull: ["$instagram", ""] },
          createdAt: 1,
          orderCount: { $size: "$orders" },
          totalSpent: { $sum: "$orders.totalAmount" },
        },
      },
      { $sort: { createdAt: -1 } },
    ]);

    res.json({ success: true, users });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Admin: set/override a customer's own referral code (e.g. to fix a clash
// or give them a custom one). Must stay unique across all customers.
app.patch("/api/admin/users/:id/referral-code", requireAdmin, async (req, res) => {
  try {
    const code = String(req.body?.code || "").trim().toUpperCase();
    if (!code) {
      return res.status(400).json({ success: false, message: "Enter a referral code" });
    }

    const clash = await User.findOne({ referralCode: code, _id: { $ne: req.params.id } });
    if (clash) {
      return res.status(400).json({ success: false, message: "That code is already in use" });
    }

    const user = await User.findByIdAndUpdate(
      req.params.id,
      { referralCode: code },
      { new: true, runValidators: true }
    );
    if (!user) return res.status(404).json({ success: false, message: "Customer not found" });

    res.json({
      success: true,
      message: `Referral code set to ${code}`,
      user: { id: user._id, referralCode: user.referralCode },
    });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Admin: assign (or clear) which referral code a customer's account is
// permanently linked to (User.referredBy/referredByCode). Normally a
// customer sets this themselves once, from their profile, but the admin can
// override or fix it here. Send an empty code to clear the link.
app.patch("/api/admin/users/:id/referred-by", requireAdmin, async (req, res) => {
  try {
    const code = String(req.body?.code || "").trim().toUpperCase();

    const user = await User.findById(req.params.id);
    if (!user) {
      return res.status(404).json({ success: false, message: "Customer not found" });
    }

    if (!code) {
      user.referredBy = null;
      user.referredByCode = "";
      await user.save();
      return res.json({ success: true, message: "Referral link cleared", user: publicUser(user) });
    }

    const owner = await User.findOne({ referralCode: code });
    if (!owner) {
      return res.status(400).json({ success: false, message: "Invalid referral code" });
    }

    if (String(owner._id) === String(user._id)) {
      return res.status(400).json({ success: false, message: "Can't link a customer to their own code" });
    }

    user.referredBy = owner._id;
    user.referredByCode = owner.referralCode;
    await user.save();

    res.json({
      success: true,
      message: `Linked to ${owner.referralCode}`,
      user: publicUser(user),
    });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Admin: set (or clear) the Instagram handle for a customer account. Used
// when an order/query arrives through Instagram and the customer didn't add
// their handle from their profile. It then shows on their profile and on all
// of their orders.
app.patch("/api/admin/users/:id/instagram", requireAdmin, async (req, res) => {
  try {
    const instagram = normalizeInstagram(req.body?.instagram);
    if (!isValidInstagramHandle(instagram)) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid Instagram username (letters, numbers, dots and underscores only)",
      });
    }

    const user = await User.findByIdAndUpdate(
      req.params.id,
      { instagram },
      { new: true, runValidators: true }
    );
    if (!user) return res.status(404).json({ success: false, message: "Customer not found" });

    res.json({
      success: true,
      message: instagram ? `Instagram saved: @${instagram}` : "Instagram removed",
      instagram,
    });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Add (positive amount) or deduct (negative amount) store-credit from a
// specific customer's wallet. This is a direct admin action — it takes
// effect immediately (no approval step, unlike a referral bonus) — but is
// still logged as a WalletTransaction so it shows up in that customer's
// wallet history alongside any referral bonuses.
app.post("/api/admin/users/:id/wallet", requireAdmin, async (req, res) => {
  try {
    const amount = Number(req.body.amount);
    const note = String(req.body.note || "").trim();

    if (!Number.isFinite(amount) || amount === 0) {
      return res.status(400).json({
        success: false,
        message: "Enter a non-zero amount",
      });
    }

    const user = await User.findById(req.params.id);

    if (!user) {
      return res
        .status(404)
        .json({ success: false, message: "Customer not found" });
    }

    const nextBalance = roundMoney((user.walletBalance || 0) + amount);

    if (nextBalance < 0) {
      return res.status(400).json({
        success: false,
        message: `That would take the wallet negative (current balance ₹${
          user.walletBalance || 0
        })`,
      });
    }

    user.walletBalance = nextBalance;
    await user.save();

    await WalletTransaction.create({
      user: user._id,
      type: "admin",
      status: "approved",
      amount,
      note,
      approvedAt: new Date(),
    });

    // Only a credit gets an email ("cashback added") — a deduction doesn't.
    if (amount > 0) {
      sendAdminWalletCreditEmail({
        user,
        amount,
        note,
        newBalance: nextBalance,
      }).catch((error) =>
        console.error("Admin wallet-credit email failed:", error.message)
      );
    }

    res.json({
      success: true,
      message: `Wallet updated — new balance ₹${nextBalance}`,
      user: { id: user._id, walletBalance: user.walletBalance },
    });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// A specific customer's orders — order number, amount, status, date — so
// the admin can look them up before deciding on a manual wallet credit.
app.get("/api/admin/users/:id/orders", requireAdmin, async (req, res) => {
  try {
    const orders = await Order.find({ user: req.params.id })
      .select("orderNumber totalAmount orderStatus paymentMethod createdAt")
      .sort({ createdAt: -1 })
      .lean();

    res.json({ success: true, orders });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// A specific customer's full wallet ledger — every admin credit/debit and
// every referral bonus (pending, approved or rejected) tied to them.
app.get(
  "/api/admin/users/:id/wallet-transactions",
  requireAdmin,
  async (req, res) => {
    try {
      const transactions = await WalletTransaction.find({
        user: req.params.id,
      })
        .sort({ createdAt: -1 })
        .lean();

      res.json({ success: true, transactions });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  }
);

// ===================== MANUAL ORDER CREATION (admin) =====================
// Lets the admin place an order on behalf of a customer who ordered by
// phone/WhatsApp, so it shows up in that customer's account exactly like a
// self-placed order. Reuses resolveCouponForOrder so a coupon can never
// behave differently here than it does at real checkout.
app.post("/api/admin/orders", requireAdmin, async (req, res) => {
  const {
    userEmail,
    customer,
    items,
    couponCode = "",
    giftProductId = "",
    paymentMethod = "cod", // "cod" or "paid" (admin already collected payment)
    useWallet = false,
    sendEmail = true,
    orderNumber: customOrderNumber = "",
    guest = false, // allow an order for someone without a DEALROOT account
  } = req.body;

  const normalizedEmail = String(userEmail || "").trim().toLowerCase();

  if (!normalizedEmail) {
    return res
      .status(400)
      .json({ success: false, message: "Customer email is required" });
  }

  if (!Array.isArray(items) || !items.length) {
    return res
      .status(400)
      .json({ success: false, message: "Add at least one product" });
  }

  if (!["cod", "paid"].includes(paymentMethod)) {
    return res
      .status(400)
      .json({ success: false, message: "Invalid payment method" });
  }

  // Optional — the admin can pin this order to a specific order ID (e.g. one
  // already quoted to the customer over WhatsApp). Left blank, it's
  // auto-generated exactly like a real checkout order.
  const trimmedOrderNumber = String(customOrderNumber || "").trim().toUpperCase();

  if (trimmedOrderNumber) {
    const clash = await Order.findOne({ orderNumber: trimmedOrderNumber });
    if (clash) {
      return res.status(400).json({
        success: false,
        message: `Order ID "${trimmedOrderNumber}" is already in use.`,
      });
    }
  }

  const session = await mongoose.startSession();
  let order = null;

  try {
    const foundUser = await User.findOne({ email: normalizedEmail });
    // A guest order is someone who ordered over the phone/WhatsApp and does
    // not want a DEALROOT account — the admin still enters their email and
    // address, the confirmation mail goes to them, and the order shows up in
    // the Orders list. If the email does belong to an account we still link
    // it, so the order also appears in their profile.
    const isGuestOrder = Boolean(guest) && !foundUser;

    if (!foundUser && !isGuestOrder) {
      throw new Error(
        "No registered customer found with that email. Ask them to sign up first, or switch to a guest order."
      );
    }

    const cleanCustomer = cleanDeliveryCustomer({
      email: normalizedEmail,
      ...customer,
    });
    validateDeliveryCustomer(cleanCustomer);

    const requestedProducts = new Map();

    for (const item of items) {
      const productId = String(item?.productId || "");
      const quantity = Number(item?.quantity);

      if (
        !mongoose.Types.ObjectId.isValid(productId) ||
        !Number.isInteger(quantity) ||
        quantity < 1
      ) {
        throw new Error("Invalid product or quantity");
      }

      requestedProducts.set(
        productId,
        (requestedProducts.get(productId) || 0) + quantity
      );
    }

    await session.withTransaction(async () => {
      const orderItems = [];
      let subtotal = 0;

      for (const [productId, quantity] of requestedProducts.entries()) {
        const product = await Product.findOneAndUpdate(
          { _id: productId, stock: { $gte: quantity } },
          { $inc: { stock: -quantity } },
          { new: true, session }
        );

        if (!product) {
          throw new Error(
            "A product is unavailable or does not have enough stock"
          );
        }

        const lineTotal = roundMoney(product.price * quantity);
        subtotal = roundMoney(subtotal + lineTotal);

        orderItems.push({
          product: product._id,
          brand: product.brand,
          title: product.title,
          images: product.images || [],
          price: product.price,
          quantity,
          subtotal: lineTotal,
          freeDelivery: Boolean(product.freeDelivery),
        });
      }

      const giftProduct = await resolveFreeGift(giftProductId, subtotal);

      if (giftProduct) {
        const giftStock = await Product.findOneAndUpdate(
          { _id: giftProduct._id, stock: { $gte: 1 } },
          { $inc: { stock: -1 } },
          { new: true, session }
        );

        if (!giftStock) {
          throw new Error("The selected free gift is out of stock");
        }

        orderItems.push({
          product: giftProduct._id,
          brand: giftProduct.brand,
          title: giftProduct.title,
          images: giftProduct.images || [],
          price: 0,
          quantity: 1,
          subtotal: 0,
          freeGift: true,
        });
      }

      const { normalizedCoupon, discountAmount, referralOwnerEmail, referralBonus } =
        await resolveCouponForOrder(
          couponCode,
          subtotal,
          paymentMethod,
          cleanCustomer.email
        );

      const deliveryFee = await deliveryFeeFor(orderItems);
      // Full price always charged — discountAmount becomes cashback, credited
      // to the buyer's wallet once this order is marked delivered.
      const totalAmount = roundMoney(subtotal + deliveryFee);

      if (totalAmount <= 0) {
        throw new Error("Order total must be greater than zero");
      }

      // Personal referral program — fully independent of the Coupon code
      // field above. If this customer's account is permanently linked to a
      // referral-code owner, that owner automatically earns 10% of this
      // order's subtotal (not counting delivery/COD fee) as cashback once
      // delivered — same as the real checkout path (see
      // buildOnlinePaymentQuote).
      const referralOwnerUser = foundUser?.referredBy || null;
      const referralCodeUsed = foundUser?.referredByCode || "";
      const referralShareAmount = referralOwnerUser
        ? roundMoney((subtotal * REFERRAL_SHARE_PERCENT) / 100)
        : 0;

      // Manual orders skip the online delivery-fee prepay step entirely
      // (nothing has been charged through Razorpay), so whichever amount is
      // still owed — the full total for a COD order, nothing for one the
      // admin marks already paid — is what wallet balance can reduce.
      let walletUsed = 0;
      let codAmount = paymentMethod === "cod" ? totalAmount : 0;

      if (
        foundUser &&
        useWallet &&
        paymentMethod === "cod" &&
        codAmount > 0 &&
        subtotal >= WALLET_MIN_SUBTOTAL
      ) {
        const walletUser = await User.findById(foundUser._id)
          .select("walletBalance")
          .session(session);
        const availableWallet = Math.max(0, walletUser?.walletBalance || 0);
        const attemptWalletUsed = roundMoney(
          Math.min(availableWallet, codAmount)
        );

        if (attemptWalletUsed > 0) {
          // Guarded debit (only succeeds if the balance is still enough) so
          // this can never race the balance below zero.
          const walletDebit = await User.updateOne(
            {
              _id: foundUser._id,
              walletBalance: { $gte: attemptWalletUsed },
            },
            { $inc: { walletBalance: -attemptWalletUsed } },
            { session }
          );

          if (walletDebit.modifiedCount === 1) {
            walletUsed = attemptWalletUsed;
            codAmount = roundMoney(codAmount - walletUsed);
          }
        }
      }

      [order] = await Order.create(
        [
          {
            orderNumber: trimmedOrderNumber || createOrderNumber(),
            user: foundUser?._id || null,
            customer: cleanCustomer,
            items: orderItems,
            deliveryFee,
            couponCode: normalizedCoupon,
            discountAmount,
            totalAmount,
            deliveryType: "courier",
            paymentMethod: paymentMethod === "paid" ? "razorpay" : "cod",
            paymentStatus: paymentMethod === "paid" ? "paid" : "pending",
            deliveryChargePaid: paymentMethod === "paid",
            deliveryChargeAmount: paymentMethod === "paid" ? totalAmount : 0,
            paymentCapturedAt: paymentMethod === "paid" ? new Date() : null,
            codAmount,
            walletUsed,
            referralOwnerEmail: referralOwnerEmail || "",
            referralBonus: referralBonus || 0,
            referralCodeUsed,
            referralOwnerUser,
            referralShareAmount,
          },
        ],
        { session }
      );

      await recordWalletSpend({
        userId: foundUser?._id,
        order,
        amount: walletUsed,
        session,
      });

      try {
        await incrementCouponUsage(normalizedCoupon, cleanCustomer.email, session);
      } catch (error) {
        console.error("Coupon usage increment failed:", error.message);
      }

      if (referralOwnerEmail && referralBonus > 0) {
        const referralOwner = await User.findOne({
          email: referralOwnerEmail,
        }).session(session);

        if (referralOwner) {
          await WalletTransaction.create(
            [
              {
                user: referralOwner._id,
                type: "referral",
                status: "pending",
                amount: referralBonus,
                order: order._id,
                orderNumber: order.orderNumber,
                orderAmount: order.totalAmount,
                buyerName: order.customer?.name || "",
                couponCode: order.couponCode,
              },
            ],
            { session }
          );
        }
      }
    });

    if (order && sendEmail) {
      sendOrderEmails(order).catch((error) =>
        console.error("Admin-created order email failed:", error.message)
      );
    }

    res.status(201).json({ success: true, order });
  } catch (error) {
    res.status(400).json({
      success: false,
      message: error.message || "Could not create the order",
    });
  } finally {
    await session.endSession();
  }
});

// ===================== REFERRAL BONUS APPROVALS (admin) =====================
// List wallet transactions across all customers — pass ?status=pending to
// get just the referral bonuses waiting on admin approval.
app.get("/api/admin/wallet-transactions", requireAdmin, async (req, res) => {
  try {
    const filter = {};
    if (req.query.status) filter.status = req.query.status;

    const transactions = await WalletTransaction.find(filter)
      .populate("user", "name email")
      .sort({ createdAt: -1 })
      .lean();

    res.json({ success: true, transactions });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Approve a pending referral bonus: credits the wallet now (guarded inside a
// transaction so it can never double-credit) and emails the customer.
app.post(
  "/api/admin/wallet-transactions/:id/approve",
  requireAdmin,
  async (req, res) => {
    const dbSession = await mongoose.startSession();

    try {
      let updatedTxn = null;

      await dbSession.withTransaction(async () => {
        const txn = await WalletTransaction.findOne({
          _id: req.params.id,
          status: "pending",
        }).session(dbSession);

        if (!txn) {
          throw new Error(
            "This bonus is not pending anymore (already approved or rejected)"
          );
        }

        await User.updateOne(
          { _id: txn.user },
          { $inc: { walletBalance: txn.amount } },
          { session: dbSession }
        );

        txn.status = "approved";
        txn.approvedAt = new Date();
        await txn.save({ session: dbSession });
        updatedTxn = txn;
      });

      sendReferralBonusEmail(updatedTxn).catch((error) =>
        console.error("Referral bonus email failed:", error.message)
      );

      res.json({
        success: true,
        message: `Approved — ₹${updatedTxn.amount} added to their wallet`,
      });
    } catch (err) {
      res.status(400).json({ success: false, message: err.message });
    } finally {
      dbSession.endSession();
    }
  }
);

// Reject a pending referral bonus — no wallet change, just marks it settled
// so it drops off the pending queue.
app.post(
  "/api/admin/wallet-transactions/:id/reject",
  requireAdmin,
  async (req, res) => {
    try {
      const txn = await WalletTransaction.findOne({
        _id: req.params.id,
        status: "pending",
      });

      if (!txn) {
        return res.status(400).json({
          success: false,
          message: "This bonus is not pending anymore",
        });
      }

      txn.status = "rejected";
      await txn.save();

      res.json({ success: true, message: "Bonus rejected" });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  }
);

// Public list of active storewide promo coupons (never exposes perUserUsage,
// assignedUserEmail, or referral bonus PII). Lets Checkout show DEAL80 & other
// active offers as one-click options.
app.get("/api/coupons/available", optionalUser, async (req, res) => {
  try {
    const now = new Date();
    let customerEmail = "";

    if (req.user?.userId) {
      const account = await User.findById(req.user.userId)
        .select("email")
        .lean();
      customerEmail = String(account?.email || "")
        .trim()
        .toLowerCase();
    }

    const rawCoupons = await Coupon.find({
      active: true,
      $and: [
        {
          $or: [
            { expiryDate: null },
            { expiryDate: { $exists: false } },
            { expiryDate: { $gt: now } },
          ],
        },
        {
          $or: [
            { assignedUserEmail: "" },
            { assignedUserEmail: { $exists: false } },
            { assignedUserEmail: null },
          ],
        },
      ],
    })
      .select(
        "_id code discountType discountValue minimumOrder maximumDiscount paymentModes maxUses perUserUsage expiryDate active assignedUserEmail"
      )
      .sort({ createdAt: -1 })
      .lean();

    const coupons = formatPublicCoupons(rawCoupons, customerEmail, now);

    res.json({
      success: true,
      coupons,
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      message: err.message || "Could not load offers",
    });
  }
});

app.post("/api/coupons/apply", optionalUser, async (req, res) => {
  try {
    const { code, subtotal, paymentMethod } = req.body;
    const normalizedCode = String(code || "").trim().toUpperCase();
    // The checkout window sends this as a number, but a stale client can send
    // a string (or nothing) — coerce it so the minimum-order check and the
    // percentage maths below can't silently produce NaN.
    const subtotalValue = Math.max(0, Number(subtotal) || 0);

    const coupon = await Coupon.findOne({
      code: normalizedCode,
      active: true,
    });

    if (!coupon) {
      return res.status(400).json({
        success: false,
        message: "Invalid coupon code",
      });
    }

    if (
      coupon.expiryDate &&
      new Date(coupon.expiryDate) < new Date()
    ) {
      return res.status(400).json({
        success: false,
        message: "Coupon expired",
      });
    }

    if (subtotalValue < coupon.minimumOrder) {
      return res.status(400).json({
        success: false,
        message: `Minimum order ₹${coupon.minimumOrder}`,
      });
    }

    // Per-customer usage limit — enforced here so the customer finds out at
    // the coupon box instead of after filling out the whole checkout form.
    // A signed-in customer is identified by the token, never by the body.
    let customerEmail = "";

    if (req.user?.userId) {
      const account = await User.findById(req.user.userId)
        .select("email")
        .lean();
      customerEmail = String(account?.email || "")
        .trim()
        .toLowerCase();
    }

    if (
      coupon.maxUses &&
      customerEmail &&
      couponUsageForEmail(coupon, customerEmail) >= coupon.maxUses
    ) {
      return res.status(400).json({
        success: false,
        message: `You have already used this coupon the maximum ${
          coupon.maxUses
        } time${coupon.maxUses > 1 ? "s" : ""}`,
      });
    }

    // Payment-mode restriction (COD only / prepaid only / both). The checkout
    // sends the method it is about to use so the customer finds out here —
    // not later, at order time.
    const allowedPaymentModes = couponAllowedPaymentModes(coupon);

    if (
      paymentMethod &&
      !allowedPaymentModes.includes(paymentModeForMethod(paymentMethod))
    ) {
      return res.status(400).json({
        success: false,
        message:
          paymentModeForMethod(paymentMethod) === "cod"
            ? "This coupon cannot be used on Cash on Delivery orders — please choose online payment"
            : "This coupon can only be used on Cash on Delivery orders",
      });
    }

    let discount = 0;

    if (coupon.discountType === "percentage") {
      // Rounded exactly like resolveCouponForOrder does at order time — an
      // unrounded value here showed "₹24.975 cashback" but credited ₹25.
      discount = Math.round(
        (subtotalValue * coupon.discountValue) / 100
      );

      if (
        coupon.maximumDiscount &&
        discount > coupon.maximumDiscount
      ) {
        discount = coupon.maximumDiscount;
      }
    } else {
      discount = coupon.discountValue;
    }

    res.json({
      success: true,
      coupon,
      discount,
      paymentModes: allowedPaymentModes,
    });

  } catch (err) {
    res.status(500).json({
      success: false,
      message: err.message,
    });
  }
});


app.delete("/api/coupons/:id", requireAdmin, async (req, res) => {
  try {
    const coupon = await Coupon.findByIdAndDelete(req.params.id);

    if (!coupon) {
      return res.status(404).json({
        success: false,
        message: "Coupon not found",
      });
    }

    res.json({
      success: true,
      message: "Coupon deleted successfully",
    });
  } catch (error) {
    res.status(400).json({
      success: false,
      message: error.message,
    });
  }
});

// Admin-only: edit an existing coupon. The code stays locked (it's the
// customer-facing identifier), everything else can be changed. Payment-mode
// rules mirror create so an edit can never drop to an invalid empty state.
app.put("/api/coupons/:id", requireAdmin, async (req, res) => {
  try {
    const coupon = await Coupon.findById(req.params.id);

    if (!coupon) {
      return res.status(404).json({
        success: false,
        message: "Coupon not found",
      });
    }

    const {
      discountType,
      discountValue,
      minimumOrder,
      maximumDiscount,
      paymentModes,
      expiryDate,
      assignedUserEmail,
      referralBonus,
      maxUses,
    } = req.body;

    if (!discountValue) {
      return res.status(400).json({
        success: false,
        message: "Discount value is required",
      });
    }

    const cleanAssignedEmail = String(assignedUserEmail || "")
      .trim()
      .toLowerCase();

    if (cleanAssignedEmail) {
      const ownerExists = await User.findOne({ email: cleanAssignedEmail });

      if (!ownerExists) {
        return res.status(400).json({
          success: false,
          message: `No registered customer found with email ${cleanAssignedEmail}`,
        });
      }
    }

    const requestedModes = Array.isArray(paymentModes)
      ? paymentModes
          .map((mode) => String(mode || "").trim().toLowerCase())
          .filter((mode) => mode === "cod" || mode === "prepaid")
      : [];
    const cleanPaymentModes = [...new Set(requestedModes)];

    if (cleanPaymentModes.length === 0) {
      return res.status(400).json({
        success: false,
        message:
          "Please choose at least one payment method: COD, prepaid (online) or both",
      });
    }

    coupon.discountType = discountType ?? coupon.discountType;
    coupon.discountValue = discountValue;
    coupon.minimumOrder = minimumOrder;
    coupon.maximumDiscount = maximumDiscount;
    coupon.paymentModes = cleanPaymentModes;
    coupon.expiryDate = expiryDate;
    coupon.assignedUserEmail = cleanAssignedEmail;
    coupon.referralBonus = cleanAssignedEmail
      ? Number(referralBonus) || 0
      : 0;
    coupon.maxUses = maxUses !== undefined ? Number(maxUses) : null;

    await coupon.save();

    res.json({
      success: true,
      message: "Coupon updated successfully",
      coupon,
    });
  } catch (error) {
    res.status(400).json({
      success: false,
      message: error.message,
    });
  }
});

app.post("/api/products", requireAdmin, async (req, res) => {
  try {
    const error = validateProduct(req.body);

    if (error) {
      return res.status(400).json({
        success: false,
        message: error,
      });
    }

    const product = await Product.create(productPayload(req.body));

    res.status(201).json({
      success: true,
      message: "Product added successfully",
      product,
    });
  } catch {
    res.status(500).json({
      success: false,
      message: "Could not add product",
    });
  }
});

app.put("/api/products/:id", requireAdmin, async (req, res) => {
  try {
    const error = validateProduct(req.body);

    if (error) {
      return res.status(400).json({
        success: false,
        message: error,
      });
    }

    // The regular product-edit form does not always send freeDelivery (the
    // dropship editor sends only its own fields), so editing must PRESERVE the
    // existing flag instead of silently resetting it.
    let existingFreeDelivery = Boolean(req.body?.freeDelivery);

    if (typeof req.body?.freeDelivery !== "boolean") {
      const existing = await Product.findById(req.params.id)
        .select("freeDelivery")
        .lean();

      existingFreeDelivery = Boolean(existing?.freeDelivery);
    }

    const payload = productPayload(req.body);
    payload.freeDelivery = existingFreeDelivery;

    const product = await Product.findByIdAndUpdate(
      req.params.id,
      payload,
      { new: true, runValidators: true }
    );

    if (!product) {
      return res.status(404).json({
        success: false,
        message: "Product not found",
      });
    }

    res.json({
      success: true,
      message: "Product updated successfully",
      product,
    });
  } catch {
    res.status(400).json({
      success: false,
      message: "Could not update product",
    });
  }
});

app.patch("/api/products/:id/stock", requireAdmin, async (req, res) => {
  try {
    const stock = Number(req.body.stock);

    if (!Number.isInteger(stock) || stock < 0) {
      return res.status(400).json({
        success: false,
        message: "Stock must be a whole positive number",
      });
    }

    const product = await Product.findByIdAndUpdate(
      req.params.id,
      { stock },
      { new: true, runValidators: true }
    );

    if (!product) {
      return res.status(404).json({
        success: false,
        message: "Product not found",
      });
    }

    res.json({
      success: true,
      message: "Stock updated successfully",
      product,
    });
  } catch {
    res.status(400).json({
      success: false,
      message: "Could not update stock",
    });
  }
});

app.delete("/api/products/:id", requireAdmin, async (req, res) => {
  try {
    const product = await Product.findByIdAndDelete(req.params.id);

    if (!product) {
      return res.status(404).json({
        success: false,
        message: "Product not found",
      });
    }

    // Reviews belong to a product page that no longer exists — clean them up
    // so ratings never reference a ghost product.
    await Review.deleteMany({ product: product._id });

    res.json({
      success: true,
      message: "Product deleted successfully",
    });
  } catch {
    res.status(400).json({
      success: false,
      message: "Could not delete product",
    });
  }
});

// ===================== DROPSHIP PRODUCT ADD (admin) =====================
// Follows the same "Add product" pattern, but in its own routes and its own
// collection. On submit it fetches the live source price, multiplies it and
// creates an ordinary catalog product that the storefront already knows how
// to render.
// "Extract from link" for the dropship form: pulls title/description/images
// from the marketplace page and the live source price (through the very same
// parser the 4-hour sync uses). Reuses the existing extraction helpers, so the
// regular Products form keeps its own untouched endpoint.
// Temporary diagnostic: reports what each fetch path returns from the server's
// own network, which is the only way to tell a marketplace block from a proxy
// block when extraction fails in production but works locally.
app.get("/api/admin/scrape-probe", requireAdmin, async (req, res) => {
  const url = String(req.query.url || "").trim();

  if (!/^https?:\/\//i.test(url)) {
    return res.status(400).json({ success: false, message: "url chahiye" });
  }

  const parsed = new URL(url);
  const encoded = encodeURIComponent(url);
  const targets = [
    ["direct", url],
    [
      "translate",
      `https://${parsed.hostname.replace(/\./g, "-")}.translate.goog${parsed.pathname}?_x_tr_sl=auto&_x_tr_tl=en&_x_tr_hl=en&_x_tr_pto=wapp`,
    ],
    ["reader", `https://r.jina.ai/${url}`],
    ["allorigins", `https://api.allorigins.win/raw?url=${encoded}`],
    ["codetabs", `https://api.codetabs.com/v1/proxy/?quest=${encoded}`],
    ["thingproxy", `https://thingproxy.freeboard.io/fetch/${url}`],
    ["isomorphic", `https://cors.isomorphic-git.org/${url}`],
    [
      "workers",
      `https://corsproxy.garmeeh.workers.dev/?url=${encoded}`,
    ],
  ];

  const results = [];

  for (const [name, target] of targets) {
    const started = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 20000);

    try {
      const response = await fetch(target, {
        headers: {
          "User-Agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
          "Accept-Language": "en-IN,en;q=0.9",
        },
        redirect: "follow",
        signal: controller.signal,
      });

      const text = await response.text();

      results.push({
        name,
        status: response.status,
        len: text.length,
        ms: Date.now() - started,
        sample: text.replace(/\s+/g, " ").slice(0, 160),
      });
    } catch (error) {
      results.push({ name, error: error.message, ms: Date.now() - started });
    } finally {
      clearTimeout(timer);
    }
  }

  // Flipkart's own page API — the same endpoint its web app calls. It is worth
  // probing because the HTML page answers 429 while this one may not.
  {
    const started = Date.now();

    try {
      const response = await fetch("https://www.flipkart.com/api/4/page/fetch", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "user-agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
          "x-user-agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 FKUA/website/42/website/Desktop",
          accept: "*/*",
          origin: "https://www.flipkart.com",
          referer: "https://www.flipkart.com/",
        },
        body: JSON.stringify({
          pageUri: `${parsed.pathname}${parsed.search}`,
          requestContext: { type: "BROWSE_PAGE" },
        }),
        signal: AbortSignal.timeout(20000),
      });

      const text = await response.text();

      results.push({
        name: "flipkart-api",
        status: response.status,
        len: text.length,
        ms: Date.now() - started,
        sample: text.replace(/\s+/g, " ").slice(0, 160),
      });
    } catch (error) {
      results.push({
        name: "flipkart-api",
        error: error.message,
        ms: Date.now() - started,
      });
    }
  }

  res.set("Cache-Control", "no-store");
  res.json({ success: true, results });
});

app.post(
  "/api/admin/dropship-products/extract",
  requireAdmin,
  async (req, res) => {
    try {
      const url = String(req.body?.url || "").trim();

      if (!/^https?:\/\//i.test(url)) {
        return res.status(400).json({
          success: false,
          message: "Valid product link paste karein (https://...)",
        });
      }

      // URL decides the platform; the form's own dropdown is the fallback for
      // links on a mirror domain.
      const requestedPlatform = String(req.body?.platform || "").trim();
      const platform =
        platformForUrl(url) ||
        DROPSHIP_PLATFORMS.find(
          (item) => item.toLowerCase() === requestedPlatform.toLowerCase()
        ) ||
        "";

      if (!platform) {
        return res.status(400).json({
          success: false,
          message:
            "Sirf Amazon / Flipkart / Shopsy / Meesho / DigiHaat links support hote hain",
        });
      }

      // DigiHaat renders its product page client-side, so read the rendered
      // version in parallel with the normal fetch. It is also the fallback when
      // the direct request cannot reach the site at all.
      const renderedPromise =
        platform === "DigiHaat"
          ? fetchDigihaatRenderedProduct(url)
          : Promise.resolve(null);

      let page = null;
      let pageError = null;

      try {
        page = await fetchSourcePage({ url, platform });
      } catch (error) {
        pageError = error;
      }

      const rendered = await renderedPromise;

      if (!page && !rendered) {
        // Both the direct request and the free proxy fallback failed. The UI
        // uses `fallback` to offer AI Screenshot Extract / manual images
        // instead of leaving the admin stuck.
        return res.status(422).json({
          success: false,
          code: pageError?.code || "FETCH_FAILED",
          canFallback: true,
          fallback: { screenshot: true, manualImages: true },
          message: `Link load nahi hua: ${
            pageError?.message || "page khali aaya"
          }`,
        });
      }

      if (!page) {
        page = { html: "", via: "rendered", warnings: [] };
      }

      // Flipkart's page API already returns the product as structured data.
      const apiProduct = page.product || null;
      const html = page.html;
      // Structured data first: the page API returns the exact buy-box price,
      // while a markup scan can catch a different variant or an EMI amount.
      const sourcePrice =
        rendered?.price || apiProduct?.price || parsePrice(html, platform) || 0;
      const inStock =
        rendered?.inStock !== undefined
          ? rendered.inStock
          : apiProduct?.inStock !== undefined
            ? apiProduct.inStock
            : parseStock(html, platform);

      const pageImages = [
        ...new Set([
          ...(rendered?.images || []),
          ...(apiProduct?.images || []),
          ...extractProductImagesFromHtml(html, url),
          ...(await extractFirstCryGalleryImages(html, url)),
        ]),
      ].slice(0, 8);

      // Amazon prints the MRP only as a label ("M.R.P.: ₹10,999.00"), never as
      // structured data, so the markup is the only place to read it from.
      const parseMrpFromHtml = (markup) => {
        const match = String(markup).match(
          /(?:M\.?\s?R\.?\s?P\.?\s*:?|Maximum Retail Price)[\s\S]{0,160}?(?:₹|&#8377;|Rs\.?\s*)([0-9][0-9,]*(?:\.[0-9]+)?)/i
        );
        const value = Number(String(match?.[1] || "").replace(/,/g, ""));

        return Number.isFinite(value) && value > 0 ? value : 0;
      };

      const metaContent = (name) => {
        const pattern = new RegExp(
          `<meta[^>]*(?:name|property)=["']${name}["'][^>]*content=["']([^"']+)["']`,
          "i"
        );
        return html.match(pattern)?.[1] || "";
      };

      const info = {
        brand:
          rendered?.brand ||
          apiProduct?.brand ||
          html.match(/"brand"\s*:\s*\{[^}]*"name"\s*:\s*"([^"]+)"/i)?.[1] ||
          metaContent("brand") ||
          "",
        title: (
          rendered?.title ||
          apiProduct?.title ||
          metaContent("og:title") ||
          html.match(/<title[^>]*>([^<]+)<\/title>/i)?.[1] ||
          ""
        ).trim(),
        price: sourcePrice,
        mrp: rendered?.mrp || apiProduct?.mrp || parseMrpFromHtml(html),
        description: (
          rendered?.description ||
          apiProduct?.description ||
          metaContent("og:description") ||
          metaContent("description") ||
          ""
        ).trim(),
        specifications: [],
        highlights: [],
      };

      const contextText = (
        rendered?.context ||
        [
          info.title,
          info.description,
          sourcePrice ? `Price: Rs ${sourcePrice}` : "",
        ]
          .filter(Boolean)
          .join("\n")
      ).slice(0, 1000);

      // Warnings never block the extraction — they tell the admin exactly what
      // was partial so the UI can offer the screenshot / manual-upload fallback.
      const warnings = [...(page.warnings || [])];

      const uploadedImages = [];
      const pushUploaded = (imageUrl) => {
        if (imageUrl && !uploadedImages.includes(imageUrl)) {
          uploadedImages.push(imageUrl);
        }
      };

      let aiInfo = null;

      if (pageImages.length === 0) {
        warnings.push(
          "Is page se koi product image nahi mili — AI Screenshot Extract ya local image upload se images add karein."
        );
      } else {
        // Prefer the first image, but a blocked (403) or placeholder image must
        // not kill the extraction: try the next gallery images until one works.
        // Everything image-related shares one budget so a blocked CDN can never
        // stall the whole request.
        const imageDeadline = Date.now() + 30000;
        let usableImage = null;
        let chosenIndex = -1;

        for (let i = 0; i < Math.min(pageImages.length, 3); i += 1) {
          if (Date.now() + 3000 > imageDeadline) break;

          try {
            const downloaded = await fetchImageBuffer(pageImages[i], {
              referer: url,
              timeoutMs: 10000,
              budgetMs: Math.max(0, imageDeadline - Date.now()),
            });

            if (downloaded) {
              usableImage = downloaded;
              chosenIndex = i;
              break;
            }
          } catch (error) {
            console.error("Dropship extract image download failed:", error.message);
          }
        }

        if (!usableImage) {
          // Server could not download images to upload to Cloudinary, but the
          // original CDN URLs are still returned and will display fine in a
          // browser. Only add a scary warning if there are genuinely NO image
          // URLs at all — if pageImages has URLs, the preview will show them.
          if (pageImages.length === 0) {
            warnings.push(
              "Product images block ho gayi hain (HTTP 403) — images AI Screenshot Extract ya local upload se add karein. Title, price aur description phir bhi bhar diye gaye hain."
            );
          }
          // else: original CDN URLs will be returned below; browser shows them fine.
        } else {
          if (usableImage.via !== "direct") {
            warnings.push("Main image backup proxy se download hui hai.");
          }

          if (usableImage.buffer.length > 5000) {
            try {
              pushUploaded(await uploadBufferToCloudinary(usableImage.buffer));
            } catch (error) {
              console.error(
                "Dropship extract image upload failed:",
                error.message
              );
            }
          }

          // Same vision extraction as the regular form: specs + bullet points
          // come from the product photo, with the page title/price as context.
          try {
            aiInfo = await extractProductFromScreenshot(
              usableImage.buffer,
              usableImage.contentType,
              contextText
            );
          } catch (error) {
            console.error("Dropship extract AI failed:", error.message);
            warnings.push(
              "AI se specs / bullet points nahi nikle — neeche manually add karein ya AI Screenshot Extract dobara try karein."
            );
          }
        }

        // Remaining gallery images — each one fails on its own, inside budget.
        for (let i = 0; i < Math.min(pageImages.length, 6); i += 1) {
          if (i === chosenIndex) continue;
          if (Date.now() + 3000 > imageDeadline) break;

          try {
            const extra = await fetchImageBuffer(pageImages[i], {
              referer: url,
              timeoutMs: 8000,
              budgetMs: Math.max(0, imageDeadline - Date.now()),
            });

            if (!extra || extra.buffer.length <= 10000) continue;

            pushUploaded(await uploadBufferToCloudinary(extra.buffer));
          } catch (error) {
            console.error(
              "Dropship extract image upload failed:",
              error.message
            );
          }
        }
      }

      if (aiInfo) {
        info.brand = aiInfo.brand || info.brand;
        info.title = aiInfo.title || info.title;
        info.description = aiInfo.description || info.description;
        info.specifications = aiInfo.specifications || [];
        info.highlights = aiInfo.highlights || [];

        if (!info.price && aiInfo.price > 0) info.price = aiInfo.price;
      }

      // Cloudinary par upload na ho to bhi original CDN URLs wapas do.
      const images =
        uploadedImages.length > 0 ? uploadedImages : pageImages.slice(0, 5);

      if (pageImages.length > 0 && uploadedImages.length === 0) {
        warnings.push(
          "ℹ️ Images preview mein dikh rahi hain (original CDN links). Cloudinary par upload ke liye product save karne ke baad image URLs manually re-upload kar sakte hain."
        );
      }

      res.set("Cache-Control", "no-store");
      res.json({
        success: true,
        platform,
        // "direct", the backup gateway that rescued the page, or the rendered
        // DigiHaat page the images came from.
        source: rendered ? "rendered" : page.via || "direct",
        sourcePrice,
        inStock,
        info,
        images,
        warnings,
      });
    } catch (error) {
      console.error("Dropship link extract failed:", error.message);
      res.status(500).json({
        success: false,
        message: error.message || "Could not extract from link",
      });
    }
  }
);

app.post("/api/admin/dropship-products", requireAdmin, async (req, res) => {
  try {
    const body = req.body || {};
    const title = String(body.title || "").trim();
    const brand = String(body.brand || "").trim();
    const category = String(body.category || "").trim();
    const platform = String(body.platform || "").trim();
    const sourceUrl = String(body.sourceUrl || "").trim();
    const description = String(body.description || "").trim();
    const marginType = String(body.marginType || "percentage").toLowerCase();
    const marginValue = Number(
      body.marginValue === undefined || body.marginValue === ""
        ? 100
        : body.marginValue
    );

    if (!title) {
      return res
        .status(400)
        .json({ success: false, message: "Product title is required" });
    }

    if (!category) {
      return res
        .status(400)
        .json({ success: false, message: "Please choose a category" });
    }

    if (!DROPSHIP_PLATFORMS.includes(platform)) {
      return res.status(400).json({
        success: false,
        message: "Platform Amazon, Flipkart, Meesho ya DigiHaat hona chahiye",
      });
    }

    if (!/^https?:\/\//i.test(sourceUrl)) {
      return res.status(400).json({
        success: false,
        message: "Valid source product URL daalein (https://...)",
      });
    }

    if (!["percentage", "flat"].includes(marginType)) {
      return res.status(400).json({
        success: false,
        message: "Margin type percentage ya flat hona chahiye",
      });
    }

    if (!Number.isFinite(marginValue) || marginValue < 0) {
      return res.status(400).json({
        success: false,
        message: "Margin 0 ya usse zyada hona chahiye",
      });
    }

    if (marginType === "percentage" && marginValue > 1000) {
      return res.status(400).json({
        success: false,
        message: "Percentage margin 1000% se zyada nahi ho sakta",
      });
    }

    if (marginType === "flat" && marginValue > 1000000) {
      return res.status(400).json({
        success: false,
        message: "Flat margin bahut zyada hai",
      });
    }

    // Live fetch on submit — the first price is always the real source price.
    let live = null;

    try {
      live = await fetchSourceProduct({ url: sourceUrl, platform });
    } catch (error) {
      return res.status(422).json({
        success: false,
        message: `Source product fetch nahi ho paya: ${error.message}`,
      });
    }

    if (!live.price || live.price <= 0) {
      return res.status(422).json({
        success: false,
        message:
          "Source page se live price nahi mila. Link check karein (ya doosra marketplace link try karein) — product add nahi kiya gaya.",
      });
    }

    const marginRule = { marginType, marginValue };
    const sellingPrice = sellingPriceFor(live.price, marginRule);
    const outOfStock = live.inStock === false;
    const stockWhenAvailable = Math.max(
      1,
      Math.round(Number(body.stock) || 20)
    );

    const images = Array.isArray(body.images)
      ? body.images.map((img) => String(img).trim()).filter(Boolean)
      : [];

    // Same extra fields the regular product form sends with a product.
    const specifications = Array.isArray(body.specifications)
      ? body.specifications
          .map((spec) => ({
            label: String(spec?.label || "").trim(),
            value: String(spec?.value || "").trim(),
          }))
          .filter((spec) => spec.label && spec.value)
          .slice(0, 30)
      : [];

    const highlights = Array.isArray(body.highlights)
      ? body.highlights
          .map((item) => String(item).trim())
          .filter(Boolean)
          .slice(0, 15)
      : [];

    const requestedMrp = Number(body.mrp);
    const mrp =
      Number.isFinite(requestedMrp) && requestedMrp > 0
        ? Math.max(sellingPrice, Math.round(requestedMrp))
        : sellingPrice;

    const product = await Product.create({
      brand: brand || platform,
      title,
      description,
      category,
      price: sellingPrice,
      mrp,
      rating: Number(body.rating) || 0,
      reviews: Number(body.reviews) || 0,
      images,
      specifications,
      highlights,
      stock: outOfStock ? 0 : stockWhenAvailable,
      dealType: "none",
      marketplaceLinks: [{ platform, url: sourceUrl }],
      buyLink: sourceUrl,
      buyLinkLabel: `Buy on ${platform}`,
    });

    let dropship;

    try {
      dropship = await DropshipProduct.create({
        product: product._id,
        isDropship: true,
        title,
        platform,
        sourceUrl,
        marginType,
        marginValue,
        multiplier:
          marginType === "percentage"
            ? Math.min(10, Math.max(1, 1 + marginValue / 100))
            : 1,
        sourcePrice: live.price,
        sellingPrice,
        inStock: !outOfStock,
        stockWhenAvailable,
        active: true,
        lastCheckedAt: live.fetchedAt,
        lastSyncedAt: live.fetchedAt,
        lastSyncStatus: "ok",
        lastSyncError: "",
      });
    } catch (error) {
      // Never leave a catalog product behind without its dropship record.
      await Product.findByIdAndDelete(product._id).catch(() => {});
      throw error;
    }

    res.status(201).json({
      success: true,
      message: `Dropship product added — source ₹${live.price} ${marginLabelFor(
        marginRule
      )} = ₹${sellingPrice}`,
      product,
      dropship,
    });
  } catch (error) {
    console.error("Dropship product add failed:", error.message);
    res.status(500).json({
      success: false,
      message: "Could not add dropship product",
    });
  }
});

// Edit a dropship product. Its catalog entry and dropship record are kept in
// step, and the live source price is only re-read when the source link itself
// changed — an edit never fails just because a marketplace is blocking a
// re-fetch of an unchanged link.
app.put("/api/admin/dropship-products/:id", requireAdmin, async (req, res) => {
  try {
    const body = req.body || {};
    const entry = await DropshipProduct.findById(req.params.id);

    if (!entry) {
      return res.status(404).json({
        success: false,
        message: "Dropship product not found",
      });
    }

    const title = String(body.title || "").trim();
    const brand = String(body.brand || "").trim();
    const category = String(body.category || "").trim();
    const platform = String(body.platform || "").trim();
    const sourceUrl = String(body.sourceUrl || "").trim();
    const description = String(body.description || "").trim();
    const marginType = String(
      body.marginType || entry.marginType || "percentage"
    ).toLowerCase();
    const marginValue = Number(
      body.marginValue === undefined || body.marginValue === ""
        ? entry.marginValue ?? 100
        : body.marginValue
    );

    if (!title) {
      return res
        .status(400)
        .json({ success: false, message: "Product title is required" });
    }

    if (!category) {
      return res
        .status(400)
        .json({ success: false, message: "Please choose a category" });
    }

    if (!DROPSHIP_PLATFORMS.includes(platform)) {
      return res.status(400).json({
        success: false,
        message: "Platform Amazon, Flipkart, Meesho ya DigiHaat hona chahiye",
      });
    }

    if (!/^https?:\/\//i.test(sourceUrl)) {
      return res.status(400).json({
        success: false,
        message: "Valid source product URL daalein (https://...)",
      });
    }

    if (!["percentage", "flat"].includes(marginType)) {
      return res.status(400).json({
        success: false,
        message: "Margin type percentage ya flat hona chahiye",
      });
    }

    if (!Number.isFinite(marginValue) || marginValue < 0) {
      return res.status(400).json({
        success: false,
        message: "Margin 0 ya usse zyada hona chahiye",
      });
    }

    if (marginType === "percentage" && marginValue > 1000) {
      return res.status(400).json({
        success: false,
        message: "Percentage margin 1000% se zyada nahi ho sakta",
      });
    }

    if (marginType === "flat" && marginValue > 1000000) {
      return res.status(400).json({
        success: false,
        message: "Flat margin bahut zyada hai",
      });
    }

    const sourceChanged = sourceUrl !== String(entry.sourceUrl || "").trim();
    let live = null;

    if (sourceChanged) {
      try {
        live = await fetchSourceProduct({ url: sourceUrl, platform });
      } catch (error) {
        return res.status(422).json({
          success: false,
          message: `Source product fetch nahi ho paya: ${error.message}`,
        });
      }

      if (!live.price || live.price <= 0) {
        return res.status(422).json({
          success: false,
          message:
            "Source page se live price nahi mila. Link check karein — changes save nahi kiye gaye.",
        });
      }
    }

    const sourcePrice = live
      ? live.price
      : Number(entry.sourcePrice) || 0;
    const marginRule = { marginType, marginValue };
    const sellingPrice = sellingPriceFor(sourcePrice, marginRule);
    const inStock = live
      ? live.inStock !== false
      : entry.inStock !== false;
    const stockWhenAvailable = Math.max(
      1,
      Math.round(Number(body.stock) || entry.stockWhenAvailable || 20)
    );

    const images = Array.isArray(body.images)
      ? body.images.map((img) => String(img).trim()).filter(Boolean)
      : [];

    const specifications = Array.isArray(body.specifications)
      ? body.specifications
          .map((spec) => ({
            label: String(spec?.label || "").trim(),
            value: String(spec?.value || "").trim(),
          }))
          .filter((spec) => spec.label && spec.value)
          .slice(0, 30)
      : [];

    const highlights = Array.isArray(body.highlights)
      ? body.highlights
          .map((item) => String(item).trim())
          .filter(Boolean)
          .slice(0, 15)
      : [];

    const requestedMrp = Number(body.mrp);
    const mrp =
      Number.isFinite(requestedMrp) && requestedMrp > 0
        ? Math.max(sellingPrice, Math.round(requestedMrp))
        : sellingPrice;

    const catalog = await Product.findById(entry.product);

    if (!catalog) {
      return res.status(404).json({
        success: false,
        message:
          "Linked catalog product missing — delete this entry and add the product again",
      });
    }

    await Product.findByIdAndUpdate(entry.product, {
      brand: brand || platform,
      title,
      description,
      category,
      price: sellingPrice,
      mrp,
      rating: Number(body.rating) || 0,
      reviews: Number(body.reviews) || 0,
      images,
      specifications,
      highlights,
      stock: inStock ? stockWhenAvailable : 0,
      marketplaceLinks: [{ platform, url: sourceUrl }],
      buyLink: sourceUrl,
      buyLinkLabel: `Buy on ${platform}`,
    });

    entry.title = title;
    entry.platform = platform;
    entry.sourceUrl = sourceUrl;
    entry.marginType = marginType;
    entry.marginValue = marginValue;
    entry.multiplier =
      marginType === "percentage"
        ? Math.min(10, Math.max(1, 1 + marginValue / 100))
        : 1;
    entry.sourcePrice = sourcePrice;
    entry.sellingPrice = sellingPrice;
    entry.inStock = inStock;
    entry.stockWhenAvailable = stockWhenAvailable;

    if (live) {
      entry.lastCheckedAt = live.fetchedAt;
      entry.lastSyncedAt = live.fetchedAt;
      entry.lastSyncStatus = "ok";
      entry.lastSyncError = "";
    }

    await entry.save();

    const product = await Product.findById(entry.product).lean();

    res.json({
      success: true,
      message: `Dropship product updated — source ₹${sourcePrice} ${marginLabelFor(
        marginRule
      )} = ₹${sellingPrice}`,
      product,
      dropship: entry,
    });
  } catch (error) {
    console.error("Dropship product update failed:", error.message);
    res.status(500).json({
      success: false,
      message: "Could not update dropship product",
    });
  }
});

// Admin listing for the Dropship tab only — the regular product list is
// served by the untouched /api/products endpoint.
app.get("/api/admin/dropship-products", requireAdmin, async (req, res) => {
  try {
    const dropshipProducts = await DropshipProduct.find({})
      .sort({ createdAt: -1 })
      .lean();

    const productIds = dropshipProducts.map((item) => item.product);
    // The Dropship tab's Edit action fills the form from this payload, so the
    // editable catalog fields are included too.
    const products = await Product.find({ _id: { $in: productIds } })
      .select(
        "title brand description category price mrp stock images specifications highlights rating reviews"
      )
      .lean();

    const productById = new Map(
      products.map((product) => [String(product._id), product])
    );

    res.set("Cache-Control", "no-store");
    res.json({
      success: true,
      dropshipProducts: dropshipProducts.map((item) => ({
        ...item,
        catalog: productById.get(String(item.product)) || null,
      })),
    });
  } catch (error) {
    console.error("Dropship list failed:", error.message);
    res.status(500).json({
      success: false,
      message: "Could not load dropship products",
    });
  }
});

// Manual "sync now" for the admin tab. The periodic scheduler below calls the
// exact same routine every 4 hours.
app.post("/api/admin/dropship-products/sync", requireAdmin, async (req, res) => {
  try {
    const report = await dropshipSync.syncAll();

    res.json({
      success: true,
      message: report.skipped
        ? "Sync already running — thodi der baad check karein"
        : `Sync complete — ${report.updated} updated, ${report.failed} failed (of ${report.checked})`,
      report,
    });
  } catch (error) {
    console.error("Dropship sync failed:", error.message);
    res.status(500).json({
      success: false,
      message: "Could not run dropship sync",
    });
  }
});

// Per-product "Sync": re-reads just this one source link on demand, so the
// admin can check the live price without waiting for the 4-hour cycle or
// re-syncing the whole catalog.
app.post(
  "/api/admin/dropship-products/:id/sync",
  requireAdmin,
  async (req, res) => {
    try {
      const entry = await DropshipProduct.findById(req.params.id);

      if (!entry) {
        return res.status(404).json({
          success: false,
          message: "Dropship product not found",
        });
      }

      const result = await dropshipSync.syncOne(entry);
      const catalog = await Product.findById(entry.product)
        .select("title price mrp stock images")
        .lean();

      // A failed scrape never changes the price — say so plainly instead of
      // reporting a fake success.
      res.json({
        success: true,
        updated: Boolean(result.updated),
        message: result.updated
          ? `Synced — source ₹${entry.sourcePrice} ${marginLabelFor(
              entry
            )} = ₹${entry.sellingPrice}`
          : `Sync failed — purana price rakha gaya (${
              entry.lastSyncError || "live price nahi mila"
            })`,
        dropship: entry,
        catalog,
      });
    } catch (error) {
      console.error("Dropship single sync failed:", error.message);
      res.status(500).json({
        success: false,
        message: "Could not sync this dropship product",
      });
    }
  }
);

app.delete(
  "/api/admin/dropship-products/:id",
  requireAdmin,
  async (req, res) => {
    try {
      const entry = await DropshipProduct.findById(req.params.id);

      if (!entry) {
        return res.status(404).json({
          success: false,
          message: "Dropship product not found",
        });
      }

      // Removing the dropship record also removes its catalog entry, so the
      // storefront never keeps showing a product nobody syncs any more.
      await Product.findByIdAndDelete(entry.product).catch(() => {});
      await entry.deleteOne();

      res.json({ success: true, message: "Dropship product deleted" });
    } catch (error) {
      console.error("Dropship delete failed:", error.message);
      res.status(400).json({
        success: false,
        message: "Could not delete dropship product",
      });
    }
  }
);

// Periodic price/stock sync — every 4 hours (inside the requested 4-6h window).
function startDropshipSyncScheduler() {
  // Give the server a couple of minutes to settle after a cold start.
  setTimeout(() => {
    dropshipSync.syncAll().catch(() => {});
  }, 2 * 60 * 1000);

  setInterval(() => {
    dropshipSync
      .syncAll()
      .then((report) => {
        if (report.checked > 0) {
          console.log(
            `Dropship sync: ${report.updated} updated, ${report.failed} failed (of ${report.checked})`
          );
        }
      })
      .catch((error) => {
        console.error("Dropship sync failed:", error.message);
      });
  }, 4 * 60 * 60 * 1000);

  console.log("Dropship sync scheduler started (every 4 hours)");
}

app.post(
  "/api/payments/razorpay/create-order",
  paymentLimiter,
  // Was optionalUser — that let a stale/expired login token silently fall
  // back to a "guest" order (req.user = null) instead of rejecting the
  // request. The frontend already requires a logged-in user before it'll
  // even open checkout, so the only time that ever actually fired was when
  // someone's 7-day session token had quietly expired while the UI still
  // showed them as logged in: Razorpay still took the payment, but the
  // order was saved with no `user`, so it could never show up on their
  // "My Orders" page (which filters by user id) even though the money was
  // taken. requireUser stops the Razorpay payment from ever starting in
  // that case — the customer gets "please log in again" up front instead.
  requireUser,
  async (req, res) => {
    try {
      const instance = getRazorpay();
      const quote = await buildOnlinePaymentQuote({
  ...req.body,
  paymentMethod: req.body.paymentMethod,
  userId: req.user?.userId || null,
});
      const orderNumber = createOrderNumber();
      const tracking = sanitizeTrackingInput(req.body?.metaTracking, req);

      // Free delivery + Cash on Delivery: there is nothing to charge online.
      if (quote.amountInPaise < 1) {
        const order = await createZeroPaymentOrder({
          quote,
          orderNumber,
          userId: req.user?.userId || null,
          tracking,
        });

        return res.status(201).json({
          success: true,
          message: "Order placed",
          order,
          orderNumber,
          amount: 0,
          currency: "INR",
        });
      }

      const razorpayOrder = await instance.orders.create({
        amount: quote.amountInPaise,
        currency: "INR",
        receipt: orderNumber,
        notes: {
          dealroot_order_number: orderNumber,
        },
      });

      const paymentSession = await PaymentSession.create({
        user: req.user?.userId || null,
        orderNumber,
        customer: quote.cleanCustomer,
        items: quote.orderItems,
        deliveryFee: quote.deliveryFee,
        couponCode: quote.couponCode,
        discountAmount: quote.discountAmount,
        totalAmount: quote.totalAmount,
        payableNow: quote.payableNow,
codAmount: quote.codAmount,
walletUsed: quote.walletUsed,
referralOwnerEmail: quote.referralOwnerEmail,
referralBonus: quote.referralBonus,
referralCodeUsed: quote.referralCodeUsed,
referralOwnerUser: quote.referralOwnerUser,
referralShareAmount: quote.referralShareAmount,
paymentMethod: req.body.paymentMethod || "razorpay",
        amountInPaise: quote.amountInPaise,
        deliveryType: quote.deliveryType,
        razorpayOrderId: razorpayOrder.id,
        metaTracking: tracking,
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
      });

      if (req.user?.userId) {
        await User.findByIdAndUpdate(
          req.user.userId,
          { $set: quote.cleanCustomer },
          { runValidators: true }
        );
      }

      res.status(201).json({
        success: true,
        keyId: razorpayKeyId,
        paymentSessionId: paymentSession._id,
        razorpayOrderId: razorpayOrder.id,
        orderNumber,
        amount: quote.amountInPaise,
        currency: "INR",
        codAmount: quote.codAmount,
        walletUsed: quote.walletUsed,
      });
    } catch (error) {
      console.error(
        "Razorpay order creation failed:",
        error.error?.description || error.message
      );

      res.status(error.statusCode || 400).json({
        success: false,
        message:
          error.error?.description ||
          error.message ||
          "Could not start online payment",
      });
    }
  }
);

app.post(
  "/api/payments/razorpay/verify",
  paymentLimiter,
  optionalUser,
  async (req, res) => {
    try {
      getRazorpay();

      const paymentSessionId = String(
        req.body?.paymentSessionId || ""
      );
      const razorpayOrderId = String(
        req.body?.razorpayOrderId || ""
      );
      const razorpayPaymentId = String(
        req.body?.razorpayPaymentId || ""
      );
      const razorpaySignature = String(
        req.body?.razorpaySignature || ""
      );

      if (
        !mongoose.Types.ObjectId.isValid(paymentSessionId) ||
        !razorpayOrderId ||
        !razorpayPaymentId ||
        !razorpaySignature
      ) {
        throw new Error("Incomplete payment verification details");
      }

      const paymentSessionRecord = await PaymentSession.findOne({
        _id: paymentSessionId,
        razorpayOrderId,
      });

      if (!paymentSessionRecord) {
        const error = new Error("Payment session not found");
        error.statusCode = 404;
        throw error;
      }

      const expectedSignature = crypto
        .createHmac("sha256", razorpayKeySecret)
        .update(
          `${paymentSessionRecord.razorpayOrderId}|${razorpayPaymentId}`
        )
        .digest("hex");

      if (!signaturesMatch(razorpaySignature, expectedSignature)) {
        const error = new Error("Payment signature verification failed");
        error.statusCode = 400;
        throw error;
      }

      const payment = await getCapturedRazorpayPayment({
        razorpayOrderId: paymentSessionRecord.razorpayOrderId,
        razorpayPaymentId,
        amountInPaise: paymentSessionRecord.amountInPaise,
      });

      const order = await finaliseRazorpayPayment({
        paymentSessionRecord,
        payment,
        razorpaySignature,
        tracking: sanitizeTrackingInput(req.body?.metaTracking, req),
      });

      res.status(201).json({
        success: true,
        message: "Payment verified and order confirmed",
        order,
      });
    } catch (error) {
      console.error(
        "Razorpay verification failed:",
        error.error?.description || error.message
      );

      res.status(error.statusCode || 400).json({
        success: false,
        message:
          error.error?.description ||
          error.message ||
          "Could not verify payment",
      });
    }
  }
);

app.post("/api/payments/razorpay/webhook", async (req, res) => {
  try {
    if (!razorpayWebhookSecret) {
      return res.status(503).json({
        success: false,
        message: "Razorpay webhook is not configured",
      });
    }

    if (!Buffer.isBuffer(req.body)) {
      return res.status(400).json({
        success: false,
        message: "Webhook body must be raw",
      });
    }

    const receivedSignature = String(
      req.headers["x-razorpay-signature"] || ""
    );
    const expectedSignature = crypto
      .createHmac("sha256", razorpayWebhookSecret)
      .update(req.body)
      .digest("hex");

    if (!signaturesMatch(receivedSignature, expectedSignature)) {
      return res.status(400).json({
        success: false,
        message: "Invalid webhook signature",
      });
    }

    const event = JSON.parse(req.body.toString("utf8"));

    if (event.event !== "payment.captured") {
      return res.json({ success: true, ignored: true });
    }

    const paymentEntity = event.payload?.payment?.entity;

    if (!paymentEntity?.id || !paymentEntity?.order_id) {
      return res.json({ success: true, ignored: true });
    }

    const paymentSessionRecord = await PaymentSession.findOne({
      razorpayOrderId: paymentEntity.order_id,
    });

    if (!paymentSessionRecord) {
      return res.json({ success: true, ignored: true });
    }

    const payment = await getCapturedRazorpayPayment({
      razorpayOrderId: paymentSessionRecord.razorpayOrderId,
      razorpayPaymentId: paymentEntity.id,
      amountInPaise: paymentSessionRecord.amountInPaise,
    });

    await finaliseRazorpayPayment({
      paymentSessionRecord,
      payment,
    });

    res.json({ success: true });
  } catch (error) {
    console.error("Razorpay webhook failed:", error.message);

    if (
      ["PAYMENT_REFUNDED", "PAYMENT_REVIEW_REQUIRED"].includes(
        error.code
      )
    ) {
      return res.json({ success: true, handled: true });
    }

    res.status(500).json({
      success: false,
      message: "Webhook processing failed",
    });
  }
});

// Legacy public direct-order API bypassed Razorpay delivery prepayment.
// Secure checkout uses /api/payments/razorpay/create-order; admin orders have a separate authorized route.
app.post("/api/orders", requireUser, (req, res) => {
  return res.status(400).json({
    success: false,
    message: "Please use secure checkout to place your order and complete any required online payment.",
  });
});

app.get("/api/orders", requireAdmin, async (req, res) => {
  try {
    const orders = await Order.find().sort({ createdAt: -1 }).lean();

    // Orders only snapshot the delivery details, so the customer's Instagram
    // handle is looked up from their account here. `customer.instagram` (set
    // on guest orders by the admin) wins when present.
    const userIds = [...new Set(orders.map((order) => order.user).filter(Boolean).map(String))];
    const instagramByUser = new Map();

    if (userIds.length > 0) {
      const accounts = await User.find({ _id: { $in: userIds } })
        .select("instagram")
        .lean();
      accounts.forEach((account) =>
        instagramByUser.set(String(account._id), account.instagram || "")
      );
    }

    // Repeat orders shouldn't need the handle pasted again: fall back to the
    // account matching the delivery email, and then to the handle saved on
    // any earlier order from the same email/phone (covers guest orders too).
    const emails = [
      ...new Set(
        orders
          .map((order) => String(order.customer?.email || "").trim().toLowerCase())
          .filter(Boolean)
      ),
    ];
    const phones = [
      ...new Set(
        orders
          .map((order) => String(order.customer?.phone || "").replace(/\D/g, ""))
          .filter(Boolean)
      ),
    ];

    const instagramByEmail = new Map();
    if (emails.length > 0) {
      const accounts = await User.find({ email: { $in: emails } })
        .select("email instagram")
        .lean();
      accounts.forEach((account) => {
        if (account.instagram) {
          instagramByEmail.set(String(account.email || "").toLowerCase(), account.instagram);
        }
      });
    }

    const instagramByPhone = new Map();
    if (emails.length > 0 || phones.length > 0) {
      const conditions = [];
      if (emails.length > 0) conditions.push({ "customer.email": { $in: emails } });
      if (phones.length > 0) conditions.push({ "customer.phone": { $in: phones } });

      const previousOrders = await Order.find({
        $or: conditions,
        "customer.instagram": { $nin: ["", null] },
      })
        .sort({ createdAt: -1 })
        .select("customer.email customer.phone customer.instagram")
        .lean();

      previousOrders.forEach((previous) => {
        const handle = previous.customer?.instagram;
        if (!handle) return;

        const email = String(previous.customer?.email || "").trim().toLowerCase();
        const phone = String(previous.customer?.phone || "").replace(/\D/g, "");

        if (email && !instagramByEmail.has(email)) instagramByEmail.set(email, handle);
        if (phone && !instagramByPhone.has(phone)) instagramByPhone.set(phone, handle);
      });
    }

    const shapedOrders = orders.map((order) => {
      const email = String(order.customer?.email || "").trim().toLowerCase();
      const phone = String(order.customer?.phone || "").replace(/\D/g, "");

      return {
        ...order,
        customer: {
          ...order.customer,
          instagram:
            order.customer?.instagram ||
            instagramByUser.get(String(order.user)) ||
            instagramByEmail.get(email) ||
            instagramByPhone.get(phone) ||
            "",
        },
      };
    });

    res.json({
      success: true,
      count: shapedOrders.length,
      orders: shapedOrders,
    });
  } catch {
    res.status(500).json({
      success: false,
      message: "Could not load orders",
    });
  }
});

// Admin: paste an Instagram handle straight onto an order (e.g. the order
// came from an Instagram DM). It's saved on the linked customer account so it
// also appears in their profile and every other order; guest orders keep it
// on the order itself.
app.patch("/api/admin/orders/:id/instagram", requireAdmin, async (req, res) => {
  try {
    const instagram = normalizeInstagram(req.body?.instagram);
    if (!isValidInstagramHandle(instagram)) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid Instagram username (letters, numbers, dots and underscores only)",
      });
    }

    const order = await Order.findById(req.params.id);
    if (!order) return res.status(404).json({ success: false, message: "Order not found" });

    order.set("customer.instagram", instagram);
    await order.save();

    // Save it on the customer account too, even when this order wasn't linked
    // to one (guest checkout) — matching by delivery email keeps the profile
    // and every future order in sync.
    let accountId = order.user;
    if (!accountId && order.customer?.email) {
      const account = await User.findOne({
        email: String(order.customer.email).trim().toLowerCase(),
      })
        .select("_id")
        .lean();
      accountId = account?._id || null;
    }

    if (accountId) {
      await User.findByIdAndUpdate(accountId, { instagram }, { runValidators: true });
    }

    res.json({
      success: true,
      message: instagram ? `Instagram saved: @${instagram}` : "Instagram removed",
      instagram,
    });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

const orderStatusLabels = {
  placed: "Order Placed",
  confirmed: "Order Confirmed",
  packed: "Order Packed",
  shipped: "Order Shipped",
  delivered: "Order Delivered",
  cancelled: "Order Cancelled",
  returned: "Order Returned",
  not_delivered: "Not Delivered / Returned to Origin",
};

const orderStatusEmojis = {
  placed: "📦",
  confirmed: "✅",
  packed: "🧳",
  shipped: "🚚",
  delivered: "🏠",
  cancelled: "❌",
  returned: "↩️",
  not_delivered: "📦❌",
};

// Notify the customer by email whenever their order status changes.
async function sendOrderStatusEmail(order, customNote = "") {
  if (!order) return;

  const customerEmail =
    String(order.customer?.email || "").trim() ||
    (order.user
      ? (await User.findOne({ _id: order.user }).select("email"))?.email
      : "") ||
    "";

  if (!customerEmail) return;

  if (process.env.ORDER_STATUS_EMAIL_DRY_RUN === "true") {
    console.log(
      "[dry-run] Status email " + order.orderNumber + " → " + order.orderStatus
    );
    return;
  }

  const label = orderStatusLabels[order.orderStatus] || order.orderStatus;
  const emoji = orderStatusEmojis[order.orderStatus] || "📦";
  const siteUrl = seoSiteUrl;
  const trackUrl =
    siteUrl + "/track?order=" + encodeURIComponent(order.orderNumber || "");
  const isReturnOrUndelivered =
    order.orderStatus === "returned" || order.orderStatus === "not_delivered";
  const noteToShow = String(
    customNote ||
      (isReturnOrUndelivered || order.orderStatus === "cancelled"
        ? order.adminNote
        : "") ||
      ""
  ).trim();

  const bannerColor =
    order.orderStatus === "not_delivered"
      ? "#be123c"
      : order.orderStatus === "returned"
      ? "#b45309"
      : "#e21c48";

  const bannerSubtitle =
    order.orderStatus === "not_delivered"
      ? "Delivery update on your order 📦"
      : order.orderStatus === "returned"
      ? "Return update on your order ↩️"
      : "Your order is on the move 🛍️";

  const cardBg =
    order.orderStatus === "not_delivered"
      ? "#fff1f2"
      : order.orderStatus === "returned"
      ? "#fffbeb"
      : "#fff5f7";

  const cardBorder =
    order.orderStatus === "not_delivered"
      ? "#fecdd3"
      : order.orderStatus === "returned"
      ? "#fef3c7"
      : "#ffd6de";

  const cardTitleColor =
    order.orderStatus === "not_delivered"
      ? "#9f1239"
      : order.orderStatus === "returned"
      ? "#92400e"
      : "#e21c48";

  const subject =
    order.orderStatus === "not_delivered"
      ? `📦❌ Delivery Unsuccessful — Order ${order.orderNumber}`
      : order.orderStatus === "returned"
      ? `↩️ Order Returned — ${order.orderNumber}`
      : `${emoji} ${label} — ${order.orderNumber}`;

  const messageText =
    order.orderStatus === "delivered"
      ? "Your order has been delivered. We hope you love it! A gentle reminder — you can review your products anytime."
      : order.orderStatus === "shipped"
      ? "Great news — your order is out for delivery and will reach you soon."
      : order.orderStatus === "not_delivered"
      ? "We wanted to let you know that the delivery partner was unable to deliver your package, and it has been marked as returned to origin."
      : order.orderStatus === "returned"
      ? "Your order has been marked as returned to our fulfillment warehouse."
      : order.orderStatus === "cancelled"
      ? "Your order has been cancelled."
      : "We're updating you on the progress of your order.";

  const reasonHtml = noteToShow
    ? '    <div style="background:#fff8e6;border:1px solid #fed7aa;border-left:4px solid #f97316;border-radius:8px;padding:14px 18px;margin:20px 0;text-align:left;">\n' +
      '      <strong style="color:#c2410c;font-size:12px;text-transform:uppercase;letter-spacing:0.5px;display:block;margin-bottom:6px;">Reason / Delivery Update:</strong>\n' +
      '      <p style="margin:0;font-size:14px;color:#374151;line-height:1.6;font-weight:500;">' +
      xmlEscape(noteToShow) +
      "</p>\n" +
      "    </div>\n"
    : "";

  const itemsHtml =
    Array.isArray(order.items) && order.items.length > 0
      ? '    <div style="margin:20px 0;border-top:1px solid #f0f0f0;padding-top:14px;text-align:left;">\n' +
        '      <div style="font-size:12px;color:#888;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px;">Order Items</div>\n' +
        order.items
          .map(
            (item) =>
              '      <div style="font-size:13px;color:#444;margin-bottom:4px;">• ' +
              xmlEscape(item.title || "Product") +
              " × " +
              (item.quantity || 1) +
              " — ₹" +
              (item.subtotal || item.price || 0) +
              "</div>\n"
          )
          .join("") +
        "    </div>\n"
      : "";

  const helpText = isReturnOrUndelivered
    ? "Questions or want to re-order? Reply to this email, write to us at dealroot.store@gmail.com, or reach us on Telegram at @Tom_andrew72."
    : "Questions? Reach us at dealroot.store@gmail.com or @Tom_andrew72 on Telegram.";

  const html =
    '<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;background:#fff;">\n' +
    '  <div style="background:' +
    bannerColor +
    ';padding:22px 28px;text-align:center;">\n' +
    '    <h1 style="color:#fff;margin:0;font-size:20px;">DEALROOT BEAUTY</h1>\n' +
    '    <p style="color:#ffe4e9;margin:6px 0 0;font-size:13px;">' +
    bannerSubtitle +
    "</p>\n" +
    "  </div>\n" +
    '  <div style="padding:28px;">\n' +
    '    <p style="font-size:14px;color:#333;">Hi ' +
    xmlEscape(order.customer?.name || "there") +
    ",</p>\n" +
    '    <div style="background:' +
    cardBg +
    ";border:1px solid " +
    cardBorder +
    ';border-radius:10px;padding:16px 20px;margin:18px 0;text-align:center;">\n' +
    '      <span style="font-size:44px;line-height:1;">' +
    emoji +
    "</span>\n" +
    '      <h2 style="margin:8px 0 4px;font-size:20px;color:' +
    cardTitleColor +
    ';">' +
    label +
    "</h2>\n" +
    '      <span style="font-size:12px;color:#999;">Order ' +
    order.orderNumber +
    "</span>\n" +
    "    </div>\n" +
    '    <p style="font-size:14px;color:#555;line-height:1.6;">' +
    messageText +
    "</p>\n" +
    reasonHtml +
    itemsHtml +
    '    <a href="' +
    trackUrl +
    '" style="display:block;text-align:center;background:' +
    bannerColor +
    ';color:#fff;text-decoration:none;padding:14px;border-radius:999px;font-size:14px;font-weight:700;">Track your order</a>\n' +
    '    <p style="font-size:12px;color:#999;margin-top:20px;line-height:1.6;text-align:center;">' +
    helpText +
    "</p>\n" +
    "  </div>\n" +
    "</div>";

  await transporter.sendMail({
    from: '"DEALROOT Beauty" <' + process.env.EMAIL_USER + ">",
    to: customerEmail,
    subject,
    html,
  });
}

app.patch("/api/orders/:id/status", requireAdmin, async (req, res) => {
  try {
    const { orderStatus, adminNote, restock } = req.body;

    if (!orderStatuses.includes(orderStatus)) {
      return res.status(400).json({
        success: false,
        message: "Please choose a valid order status",
      });
    }

    if (orderStatus === "cancelled") {
      return res.status(400).json({
        success: false,
        message: "Use the cancel order action instead",
      });
    }

    const previous = await Order.findById(req.params.id);

    if (!previous) {
      return res.status(404).json({
        success: false,
        message: "Order not found",
      });
    }

    const trimmedNote = typeof adminNote === "string" ? adminNote.trim() : "";
    const historyEntry = {
      status: orderStatus,
      at: new Date(),
      note: trimmedNote,
    };

    const updateDoc = {
      orderStatus,
      $push: {
        statusHistory: historyEntry,
      },
    };

    if (trimmedNote) {
      updateDoc.adminNote = trimmedNote;
    } else if (orderStatus !== "returned" && orderStatus !== "not_delivered") {
      updateDoc.adminNote = "";
    }

    // Auto-restock logic:
    // If order is marked "not_delivered" OR ("returned" with restock !== false) AND stock hasn't been restored yet:
    let stockRestockedNow = false;
    const shouldRestock =
      (orderStatus === "not_delivered" ||
        (orderStatus === "returned" && restock !== false)) &&
      !previous.stockRestored;

    if (shouldRestock && Array.isArray(previous.items)) {
      for (const item of previous.items) {
        const productId = item.product?._id || item.product;
        const quantity = Number(item.quantity);
        if (productId && Number.isInteger(quantity) && quantity > 0) {
          await Product.findByIdAndUpdate(productId, {
            $inc: { stock: quantity },
          });
        }
      }
      updateDoc.stockRestored = true;
      stockRestockedNow = true;
    }

    // If an order was previously delivered and is now returned/undelivered, claw back rewards
    if (
      previous.orderStatus === "delivered" &&
      (orderStatus === "returned" || orderStatus === "not_delivered")
    ) {
      reverseOrderCashback(previous).catch((error) =>
        console.error("Cashback reversal on return failed:", error.message)
      );
      reverseReferralBonus(previous).catch((error) =>
        console.error("Referral reversal on return failed:", error.message)
      );
    }

    const order = await Order.findByIdAndUpdate(req.params.id, updateDoc, {
      new: true,
      runValidators: true,
    });

    if (orderStatus !== previous.orderStatus || trimmedNote) {
      sendOrderStatusEmail(order, trimmedNote).catch((error) =>
        console.error("Order status email failed:", error.message)
      );

      if (orderStatus === "delivered") {
        creditReferralBonus(order).catch((error) =>
          console.error("Referral bonus credit failed:", error.message)
        );
      }
    }

    res.json({
      success: true,
      message:
        orderStatus !== previous.orderStatus
          ? "Order marked as " +
            (orderStatusLabels[orderStatus] || orderStatus) +
            (stockRestockedNow ? " · Stock restored" : "") +
            " — customer notified by email"
          : "Order status updated",
      order,
    });
  } catch (error) {
    console.error("Order status update failed:", error.message);
    res.status(500).json({
      success: false,
      message: error.message || "Could not update order status",
    });
  }
});

// Admin: credit an order's coupon cashback to the buyer's wallet. Nothing is
// credited automatically on delivery, so this is the only way cashback goes
// out — it keeps the wallet ledger, the cashbackCredited flag (which the
// return flow uses to claw the amount back) and the customer email in sync.
app.post("/api/admin/orders/:id/cashback", requireAdmin, async (req, res) => {
  try {
    const order = await Order.findById(req.params.id);

    if (!order) {
      return res
        .status(404)
        .json({ success: false, message: "Order not found" });
    }

    if (["cancelled", "returned", "not_delivered"].includes(order.orderStatus)) {
      return res.status(400).json({
        success: false,
        message: "Cancelled, returned, or undelivered orders don't get cashback",
      });
    }

    if (!order.user) {
      return res.status(400).json({
        success: false,
        message: "This is a guest order — there is no wallet to credit",
      });
    }

    if (!(order.discountAmount > 0)) {
      return res.status(400).json({
        success: false,
        message: "This order has no coupon cashback",
      });
    }

    if (order.cashbackCredited) {
      return res.status(400).json({
        success: false,
        message: "Cashback is already credited for this order",
      });
    }

    const credited = await creditOrderCashback(order);

    if (!credited) {
      return res.status(400).json({
        success: false,
        message: "Could not credit this cashback",
      });
    }

    const updated = await Order.findById(order._id);

    res.json({
      success: true,
      message: `Cashback \u20b9${order.discountAmount} added to the customer's wallet`,
      order: updated,
    });
  } catch (err) {
    res.status(400).json({
      success: false,
      message: err.message || "Could not credit this cashback",
    });
  }
});

// Admin: record what the courier actually charged for this order. The sales
// tab subtracts this instead of the delivery fee charged to the customer, so
// a fluctuating delivery rate still leaves profit accurate. Send null/"" to
// clear it and fall back to the customer-facing fee.
app.patch("/api/orders/:id/delivery-cost", requireAdmin, async (req, res) => {
  try {
    const raw = req.body?.deliveryCost;
    const clearing =
      raw === null || raw === undefined || String(raw).trim() === "";
    const deliveryCost = clearing ? null : Number(raw);

    if (!clearing && (!Number.isFinite(deliveryCost) || deliveryCost < 0)) {
      return res.status(400).json({
        success: false,
        message: "Delivery cost must be 0 or more",
      });
    }

    const order = await Order.findByIdAndUpdate(
      req.params.id,
      { deliveryCost },
      { new: true, runValidators: true }
    );

    if (!order) {
      return res.status(404).json({
        success: false,
        message: "Order not found",
      });
    }

    res.json({
      success: true,
      message: clearing
        ? "Delivery cost cleared — using the customer delivery fee"
        : `Delivery cost set to ₹${deliveryCost}`,
      order,
    });
  } catch {
    res.status(400).json({
      success: false,
      message: "Could not update delivery cost",
    });
  }
});

// Admin: set the tracking link and/or the courier AWB for an order. The AWB is
// what lets the storefront show live Delhivery scans without the customer
// leaving the site; the link stays as a fallback for other couriers.
app.patch("/api/orders/:id/tracking", requireAdmin, async (req, res) => {
  try {
    const body = req.body || {};
    const updates = {};

    if (Object.prototype.hasOwnProperty.call(body, "trackingLink")) {
      const url = String(body.trackingLink || "").trim();

      if (url && !/^https?:\/\//i.test(url)) {
        return res.status(400).json({
          success: false,
          message: "Tracking link must be a valid URL",
        });
      }

      updates.trackingLink = url;
    }

    if (Object.prototype.hasOwnProperty.call(body, "awb")) {
      const awb = String(body.awb || "")
        .replace(/[^A-Za-z0-9]/g, "")
        .toUpperCase();
      const requestedCourier = String(body.courier || "delhivery")
        .trim()
        .toLowerCase();
      const courier = ["delhivery", "bluedart", "other"].includes(
        requestedCourier
      )
        ? requestedCourier
        : "delhivery";

      if (awb && (awb.length < 6 || awb.length > 20)) {
        return res.status(400).json({
          success: false,
          message: "Enter a valid AWB / waybill number",
        });
      }

      updates.awb = awb;
      updates.courier = awb ? courier : "";
      // A changed AWB means the cached scans belong to the old parcel.
      if (awb) shipmentCache.delete(awb);
    }

    if (Object.keys(updates).length === 0) {
      return res.status(400).json({
        success: false,
        message: "Nothing to update",
      });
    }

    const order = await Order.findByIdAndUpdate(req.params.id, updates, {
      new: true,
      runValidators: true,
    });

    if (!order) {
      return res.status(404).json({
        success: false,
        message: "Order not found",
      });
    }

    // Warm the tracking cache in the background so the customer's first view
    // of this order already has scans (Ship24 can take up to a minute).
    if (order.awb) {
      fetchShipmentForOrder(order.courier, order.awb).catch(() => {});
    }

    const message = updates.awb
      ? "AWB saved — live tracking is on for this order"
      : Object.prototype.hasOwnProperty.call(updates, "awb")
      ? "AWB removed"
      : updates.trackingLink
      ? "Tracking link updated"
      : "Tracking link removed";

    res.json({ success: true, message, order });
  } catch {
    res.status(400).json({
      success: false,
      message: "Could not update tracking details",
    });
  }
});

app.post("/api/orders/:id/cancel", requireAdmin, async (req, res) => {
  const session = await mongoose.startSession();

  try {
    let order;

    await session.withTransaction(async () => {
      order = await Order.findOne({ _id: req.params.id }).session(session);

      if (!order) {
        throw new Error("Order not found");
      }

      if (order.orderStatus === "cancelled") {
        throw new Error("This order has already been cancelled");
      }

      if (["shipped", "delivered"].includes(order.orderStatus)) {
        throw new Error(
          "A shipped or delivered order cannot be cancelled from admin"
        );
      }

      for (const item of order.items) {
        await Product.findByIdAndUpdate(
          item.product,
          { $inc: { stock: item.quantity } },
          { session }
        );
      }

      order.orderStatus = "cancelled";
      order.stockRestored = true;
      order.cancelledAt = new Date();
      order.statusHistory.push({ status: "cancelled", at: new Date() });

if (!order.customer.state) {
  order.customer.state = "Uttar Pradesh";
}

      await order.save({
  session,
  validateBeforeSave: false,
});
    });

    sendOrderStatusEmail(order).catch((error) =>
      console.error("Cancellation email failed:", error.message)
    );

    res.json({
      success: true,
      message: "Order cancelled and stock restored",
      order,
    });
} catch (error) {
  console.log("=================================");
  console.log("CANCEL ORDER ERROR");
  console.log(error);
  console.log(error.message);
  console.log("=================================");

  res.status(400).json({
    success: false,
    message: error.message || "Could not cancel order",
  });
} finally {
    await session.endSession();
  }
});

const updateProductRating = async (productId) => {
  const reviews = await Review.find({ product: productId });

  const totalReviews = reviews.length;

  const averageRating =
    totalReviews === 0
      ? 0
      : reviews.reduce((sum, review) => sum + review.rating, 0) /
        totalReviews;

  await Product.findByIdAndUpdate(productId, {
    rating: Number(averageRating.toFixed(1)),
    reviews: totalReviews,
  });
};


// ===========================
// ABANDONED CART RECOVERY
// ===========================
const abandonedCartSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      unique: true,
      index: true,
    },
    email: { type: String, default: "", lowercase: true, trim: true },
    name: { type: String, default: "" },
    items: [
      {
        product: { type: mongoose.Schema.Types.ObjectId, ref: "Product" },
        title: { type: String, default: "" },
        brand: { type: String, default: "" },
        price: { type: Number, default: 0 },
        image: { type: String, default: "" },
        quantity: { type: Number, default: 1 },
        subtotal: { type: Number, default: 0 },
      },
    ],
    subtotal: { type: Number, default: 0 },
    couponCode: { type: String, default: "" },
    couponId: { type: mongoose.Schema.Types.ObjectId, ref: "Coupon", default: null },
    status: { type: String, enum: ["pending", "processing", "emailed"], default: "pending" },
    lastSeenAt: { type: Date, default: Date.now },
    emailSentAt: { type: Date, default: null },
  },
  { timestamps: true }
);
const AbandonedCart = mongoose.model("AbandonedCart", abandonedCartSchema);

// Config (override via env on Render/local)
const cartRecoveryHours = Number(process.env.CART_RECOVERY_HOURS || 1);
const cartRecoveryDiscount = Number(process.env.CART_RECOVERY_DISCOUNT || 5);
const cartRecoveryMinOrder = Number(process.env.CART_RECOVERY_MIN_ORDER || 499);
const cartRecoveryMaxDiscount = Number(process.env.CART_RECOVERY_MAX_DISCOUNT || 150);
const cartRecoveryValidHours = Number(process.env.CART_RECOVERY_VALID_HOURS || 24);

// ===================== MARKETING EMAIL KILL SWITCH =====================
// Brevo's sending quota is shared by every outgoing message, so bulk/marketing
// mail (new-arrival newsletters, abandoned-cart nudges) is OFF by default and
// only runs when MARKETING_EMAILS_ENABLED=true is set explicitly. Transactional
// mail — OTP, order confirmation, status, payment, refund, wallet, admin alerts
// — never goes through this gate.
const marketingEmailsEnabled = () =>
  String(process.env.MARKETING_EMAILS_ENABLED || "").trim().toLowerCase() ===
  "true";


// Save a logged-in user's cart snapshot so we can recover it later. Sending an
// empty items array (or an empty cart after checkout) clears the snapshot.
app.post("/api/cart/save", requireUser, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId);
    if (!user) {
      return res.status(404).json({ success: false, message: "Account not found" });
    }

    const rawItems = Array.isArray(req.body?.items) ? req.body.items : [];

    if (rawItems.length === 0) {
      await AbandonedCart.deleteOne({ user: user._id });
      return res.json({ success: true, message: "Cart cleared" });
    }

    // Normalise against the real catalogue (server-side prices, never trust
    // the client for price/title).
    const items = [];
    let subtotal = 0;

    for (const item of rawItems.slice(0, 50)) {
      const productId = String(item?.productId || "");
      if (!mongoose.Types.ObjectId.isValid(productId)) continue;

      const product = await Product.findById(productId);
      if (!product) continue;

      const quantity = Math.max(1, Math.min(Number(item.quantity) || 1, 99));
      const lineTotal = Math.round(product.price * quantity * 100) / 100;
      subtotal += lineTotal;

      items.push({
        product: product._id,
        title: product.title,
        brand: product.brand,
        price: product.price,
        image: product.images?.[0] || "",
        quantity,
        subtotal: lineTotal,
      });
    }

    if (items.length === 0) {
      return res.json({ success: true, message: "Nothing to save" });
    }

    const existing = await AbandonedCart.findOne({ user: user._id });

    await AbandonedCart.findOneAndUpdate(
      { user: user._id },
      {
        $set: {
          email: user.email,
          name: user.name,
          items,
          subtotal: Math.round(subtotal * 100) / 100,
          lastSeenAt: new Date(),
          // Never re-email within the same abandoned episode.
          status: existing?.status === "emailed" ? "emailed" : "pending",
        },
      },
      { upsert: true, returnDocument: "after" }
    );

    res.json({ success: true, message: "Cart saved" });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Admin: list recent abandoned carts.
app.get("/api/admin/cart-recovery", requireAdmin, async (req, res) => {
  try {
    const carts = await AbandonedCart.find()
      .sort({ lastSeenAt: -1 })
      .limit(25);
    res.json({ success: true, carts });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Creates a unique discount coupon for one abandoned cart. Reuses the real
// Coupon collection so checkout applies it like any admin-created coupon.
async function createRecoveryCoupon() {
  let code = "";

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const candidate =
      "CART" +
      cartRecoveryDiscount +
      "-" +
      crypto.randomBytes(3).toString("hex").toUpperCase();

    const exists = await Coupon.findOne({ code: candidate });
    if (!exists) {
      code = candidate;
      break;
    }
  }

  if (!code) return null;

  return Coupon.create({
    code,
    discountType: "percentage",
    discountValue: cartRecoveryDiscount,
    minimumOrder: cartRecoveryMinOrder,
    maximumDiscount: cartRecoveryMaxDiscount,
    expiryDate: new Date(Date.now() + cartRecoveryValidHours * 3600 * 1000),
    active: true,
  });
}

async function sendAbandonedCartEmail(cart, coupon) {
  const siteUrl = seoSiteUrl;
  if (process.env.CART_RECOVERY_DRY_RUN === "true") {
    console.log("[dry-run] Would email " + cart.email + " with coupon " + coupon.code);
    return;
  }

  const itemsHtml = (cart.items || [])
    .map(
      (item) =>
        "      <tr>\n" +
        '        <td style="padding:12px;border-bottom:1px solid #eee;">\n' +
        "          <table><tr>\n" +
        '            <td style="padding-right:14px;">' +
        (item.image
          ? '<img src="' + item.image + '" width="60" height="76" style="border-radius:8px;object-fit:cover;" alt="" />'
          : "") +
        "</td>\n" +
        '            <td style="vertical-align:middle;">\n' +
        '              <strong style="font-size:13px;color:#333;display:block;">' +
        xmlEscape(item.title) +
        "</strong>\n" +
        '              <span style="color:#999;font-size:12px;">' +
        xmlEscape(item.brand || "") +
        " &bull; Qty: " +
        item.quantity +
        "</span>\n" +
        "            </td>\n" +
        "          </tr></table>\n" +
        "        </td>\n" +
        '        <td style="padding:12px;border-bottom:1px solid #eee;text-align:right;white-space:nowrap;font-size:14px;color:#333;font-weight:600;">₹' +
        item.price +
        "</td>\n" +
        "      </tr>"
    )
    .join("\n");

  const subject =
    "Your DEALROOT cart is waiting — earn " + cartRecoveryDiscount + "% cashback!";

  const html =
    '<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;background:#fff;">\n' +
    '  <div style="background:#e21c48;padding:22px 28px;text-align:center;">\n' +
    '    <h1 style="color:#fff;margin:0;font-size:20px;">DEALROOT BEAUTY</h1>\n' +
    '    <p style="color:#ffe4e9;margin:6px 0 0;font-size:13px;">You left something beautiful behind 💄</p>\n' +
    "  </div>\n" +
    '  <div style="padding:28px;">\n' +
    '    <p style="font-size:14px;color:#333;">Hi ' +
    xmlEscape(cart.name || "there") +
    ",</p>\n" +
    '    <p style="font-size:14px;color:#555;line-height:1.6;">Your cart is still saved and waiting for you. Complete your order in the next few days and earn <strong style="color:#7c3aed;">' +
    cartRecoveryDiscount +
    "% cashback</strong> in your wallet once it's delivered — it's our little nudge to treat yourself.</p>\n" +
    '    <div style="background:#fff5f7;border:1px solid #ffd6de;border-radius:10px;padding:16px 20px;margin:18px 0;text-align:center;">\n' +
    '      <span style="font-size:12px;color:#999;display:block;margin-bottom:6px;">USE THIS CODE AT CHECKOUT</span>\n' +
    '      <span style="font-size:26px;font-weight:800;color:#e21c48;letter-spacing:3px;">' +
    coupon.code +
    "</span>\n" +
    '      <span style="font-size:12px;color:#999;display:block;margin-top:8px;">' +
    cartRecoveryDiscount +
    "% cashback up to ₹" +
    cartRecoveryMaxDiscount +
    " &bull; Min. order ₹" +
    cartRecoveryMinOrder +
    " &bull; Valid " +
    cartRecoveryValidHours +
    " hours</span>\n" +
    "    </div>\n" +
    '    <a href="' +
    siteUrl +
    '" style="display:block;text-align:center;background:#e21c48;color:#fff;text-decoration:none;padding:14px;border-radius:999px;font-size:14px;font-weight:700;">Return to your cart</a>\n' +
    '    <p style="font-size:12px;color:#999;margin-top:20px;line-height:1.6;text-align:center;">Questions? Reach us at dealroot.store@gmail.com or @Tom_andrew72 on Telegram.</p>\n' +
    "  </div>\n" +
    "</div>";

  await transporter.sendMail({
    from: '"DEALROOT Beauty" <' + process.env.EMAIL_USER + ">",
    to: cart.email,
    subject,
    html,
  });
}

// Auto-generated recovery coupons (code like "CART5-A1B2C3") are single-use,
// throwaway codes — once they expire they're just clutter in the admin
// Coupons list, so every scan sweeps out the expired ones. Manually-created
// coupons never match this pattern, so they're never touched here.
async function cleanupExpiredRecoveryCoupons() {
  try {
    const result = await Coupon.deleteMany({
      code: { $regex: /^CART\d+-[0-9A-F]{6}$/ },
      expiryDate: { $lt: new Date() },
    });

    if (result.deletedCount > 0) {
      console.log(
        `Cleaned up ${result.deletedCount} expired cart-recovery coupon(s)`
      );
    }
  } catch (error) {
    console.error("Cart-recovery coupon cleanup failed:", error.message);
  }
}

async function runCartRecoveryScan() {
  await cleanupExpiredRecoveryCoupons();

  // Marketing mail is disabled by default to protect the Brevo quota.
  if (!marketingEmailsEnabled()) return 0;

  try {
    const cutoff = new Date(Date.now() - cartRecoveryHours * 3600 * 1000);

    const candidates = await AbandonedCart.find({
      status: "pending",
      email: { $ne: "" },
      lastSeenAt: { $lte: cutoff },
    })
      .select("_id")
      .limit(20);

    for (const candidate of candidates) {
      // Atomically claim the cart so a concurrent scheduler (or a restart
      // mid-scan) can never email the same cart twice.
      const cart = await AbandonedCart.findOneAndUpdate(
        { _id: candidate._id, status: "pending" },
        { $set: { status: "processing" } },
        { returnDocument: "after" }
      );

      if (!cart) continue;

      try {
        const coupon = await createRecoveryCoupon();

        if (!coupon) {
          await AbandonedCart.updateOne(
            { _id: cart._id },
            { $set: { status: "pending" } }
          );
          continue;
        }

        await sendAbandonedCartEmail(cart, coupon);

        cart.couponCode = coupon.code;
        cart.couponId = coupon._id;
        cart.status = "emailed";
        cart.emailSentAt = new Date();
        await cart.save();

        console.log(
          "Cart recovery email sent to " + cart.email + " (" + coupon.code + ")"
        );
      } catch (error) {
        console.error(
          "Cart recovery failed for " + cart.email + ":", error.message
        );
        // Transient failure (e.g. SMTP down) — allow a retry next scan.
        await AbandonedCart.updateOne(
          { _id: cart._id },
          { $set: { status: "pending" } }
        );
      }
    }

    return candidates.length;
  } catch (error) {
    console.error("Cart recovery scan error:", error.message);
    return 0;
  }
}

// Run the scan on demand (admin button / curl).
app.post("/api/admin/cart-recovery/run", requireAdmin, async (req, res) => {
  if (!marketingEmailsEnabled()) {
    return res.json({
      success: true,
      disabled: true,
      message:
        "Marketing emails are disabled — set MARKETING_EMAILS_ENABLED=true to re-enable cart recovery mail",
    });
  }

  try {
    const sent = await runCartRecoveryScan();
    res.json({
      success: true,
      message: "Recovery scan complete — " + sent + " email(s) sent",
    });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// Scheduled scan: on startup + every 15 minutes.
function startCartRecoveryScheduler() {
  runCartRecoveryScan().catch(() => {});
  setInterval(() => {
    runCartRecoveryScan().catch(() => {});
  }, 15 * 60 * 1000);
  console.log("Abandoned cart recovery scheduler started (every 15 min)");
}

// ===================== NEW PRODUCTS DAILY EMAIL =====================
// Every 24 hours, find recently added products and email all registered
// customers with a "New Arrivals" newsletter. The lookback window defaults to
// 24 hours, but can be widened (e.g. 168 = 7 days) with NEW_ARRIVAL_WINDOW_HOURS
// so a campaign can still go out when nothing was added in the last day.
const newArrivalWindowHours = (() => {
  const raw = Number(process.env.NEW_ARRIVAL_WINDOW_HOURS);
  if (!Number.isFinite(raw) || raw <= 0) return 24;
  return Math.min(Math.round(raw), 24 * 90); // cap at 90 days
})();

const newArrivalWindowMs = newArrivalWindowHours * 60 * 60 * 1000;
let lastNewProductEmailSent = null;
let lastNewProductEmailCount = 0;
let newProductEmailRunning = false;
let newProductEmailError = null;
let lastNewProductEmailFailures = [];

async function sendNewProductEmails({ windowHours } = {}) {
  // Bulk campaign — blocked unless marketing mail is explicitly enabled.
  if (!marketingEmailsEnabled()) {
    console.log("New product email: disabled — skipped");
    return 0;
  }

  // A one-off manual campaign can widen the window without changing what the
  // daily scheduler does (otherwise the same products would be re-sent daily).
  const hours = windowHours || newArrivalWindowHours;
  const since = new Date(Date.now() - hours * 60 * 60 * 1000);

  // Find products created in the last 24 hours.
  const newProducts = await Product.find({
    createdAt: { $gte: since },
  })
    .sort({ createdAt: -1 })
    .lean();

  if (!newProducts || newProducts.length === 0) {
    console.log(
      `New product email: no new products in the last ${hours}h — skipped`
    );
    return 0;
  }

  // Find all registered customers with a valid email.
  const customers = await User.find({
    email: { $exists: true, $ne: "", $ne: null },
  })
    .select("email name")
    .lean();

  if (!customers || customers.length === 0) {
    console.log("New product email: no customers found — skipped");
    return 0;
  }

  const siteUrl = seoSiteUrl;
  const money = (n) => `₹${Number(n || 0).toLocaleString("en-IN")}`;

  // Build product cards HTML.
  const productCards = newProducts
    .slice(0, 12) // max 12 products in email
    .map((p) => {
      const discount =
        p.mrp && p.price && p.mrp > p.price
          ? Math.round(((p.mrp - p.price) / p.mrp) * 100)
          : 0;
      const productUrl = `${siteUrl}/product/${p._id}`;
      const imageUrl =
        p.images && p.images.length > 0
          ? p.images[0]
          : "https://images.unsplash.com/photo-1598440947619-2c35fc9aa908?auto=format&fit=crop&w=400&q=80";

      return `
        <tr>
          <td style="padding:12px;vertical-align:top;width:250px;">
            <a href="${productUrl}" target="_blank" style="text-decoration:none;color:inherit;">
              <div style="border-radius:12px;overflow:hidden;background:#f9fafb;border:1px solid #e5e7eb;">
                <img src="${xmlEscape(imageUrl)}" alt="${xmlEscape(p.title)}" style="width:100%;height:200px;object-fit:cover;display:block;" />
                <div style="padding:14px;">
                  <div style="font-size:11px;color:#6b7280;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:4px;">${xmlEscape(p.brand || "")}</div>
                  <div style="font-size:14px;font-weight:600;color:#111;margin-bottom:8px;line-height:1.3;">${xmlEscape(p.title)}</div>
                  <div style="display:flex;align-items:center;gap:8px;">
                    <span style="font-size:16px;font-weight:700;color:#111;">${money(p.price)}</span>
                    ${discount > 0 ? `<span style="font-size:12px;color:#9ca3af;text-decoration:line-through;">${money(p.mrp)}</span><span style="font-size:11px;color:#059669;font-weight:600;background:#ecfdf5;padding:2px 6px;border-radius:4px;">${discount}% OFF</span>` : ""}
                  </div>
                </div>
              </div>
            </a>
          </td>
        </tr>`;
    })
    .join("");

  const subject = `🆕 ${newProducts.length} New Arrivals Just Dropped — Up to ${Math.max(...newProducts.map((p) => (p.mrp && p.price && p.mrp > p.price ? Math.round(((p.mrp - p.price) / p.mrp) * 100) : 0)))}% OFF!`;

  const html = `
    <div style="font-family:'Segoe UI',Arial,sans-serif;background:#f3f4f6;padding:0;margin:0;">
      <table width="100%" cellpadding="0" cellspacing="0" style="background:#f3f4f6;padding:20px 0;">
        <tr>
          <td align="center">
            <table width="600" cellpadding="0" cellspacing="0" style="background:#fff;border-radius:16px;overflow:hidden;box-shadow:0 4px 24px rgba(0,0,0,0.06);">
              <!-- Header -->
              <tr>
                <td style="background:linear-gradient(135deg,#7c3aed,#ec4899);padding:32px 40px;text-align:center;">
                  <div style="font-size:28px;margin-bottom:8px;">🛍️</div>
                  <h1 style="margin:0;color:#fff;font-size:24px;font-weight:700;letter-spacing:-0.5px;">New Arrivals Just Dropped!</h1>
                  <p style="margin:8px 0 0;color:rgba(255,255,255,0.85);font-size:14px;">${newProducts.length} fresh products added in the last ${hours >= 24 ? Math.round(hours / 24) + " days" : hours + " hours"}</p>
                </td>
              </tr>

              <!-- Products Grid -->
              <tr>
                <td style="padding:24px 20px 8px;">
                  <table width="100%" cellpadding="0" cellspacing="0">
                    ${Array.from({ length: Math.ceil(newProducts.slice(0, 12).length / 2) }, (_, row) => {
                      const pair = newProducts.slice(0, 12).slice(row * 2, row * 2 + 2);
                      return `<tr>${pair.map((p) => {
                        const discount = p.mrp && p.price && p.mrp > p.price ? Math.round(((p.mrp - p.price) / p.mrp) * 100) : 0;
                        const productUrl = `${siteUrl}/product/${p._id}`;
                        const imageUrl = p.images && p.images.length > 0 ? p.images[0] : "https://images.unsplash.com/photo-1598440947619-2c35fc9aa908?auto=format&fit=crop&w=400&q=80";
                        return `
                          <td style="padding:8px;width:50%;vertical-align:top;">
                            <a href="${productUrl}" target="_blank" style="text-decoration:none;color:inherit;display:block;">
                              <div style="border-radius:12px;overflow:hidden;background:#f9fafb;border:1px solid #e5e7eb;transition:box-shadow 0.2s;">
                                <img src="${xmlEscape(imageUrl)}" alt="${xmlEscape(p.title)}" style="width:100%;height:180px;object-fit:cover;display:block;" />
                                <div style="padding:12px;">
                                  <div style="font-size:10px;color:#6b7280;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:2px;">${xmlEscape(p.brand || "")}</div>
                                  <div style="font-size:13px;font-weight:600;color:#111;margin-bottom:6px;line-height:1.3;">${xmlEscape(p.title)}</div>
                                  <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                                    <span style="font-size:15px;font-weight:700;color:#111;">${money(p.price)}</span>
                                    ${discount > 0 ? `<span style="font-size:11px;color:#9ca3af;text-decoration:line-through;">${money(p.mrp)}</span><span style="font-size:10px;color:#059669;font-weight:600;background:#ecfdf5;padding:2px 6px;border-radius:4px;">${discount}% OFF</span>` : ""}
                                  </div>
                                </div>
                              </div>
                            </a>
                          </td>`;
                        }).join("")}</tr>`;
                    }).join("")}
                  </table>
                </td>
              </tr>

              <!-- CTA Button -->
              <tr>
                <td style="padding:20px 40px 32px;text-align:center;">
                  <a href="${siteUrl}" target="_blank" style="display:inline-block;padding:14px 40px;background:linear-gradient(135deg,#7c3aed,#ec4899);color:#fff;font-size:15px;font-weight:600;text-decoration:none;border-radius:10px;letter-spacing:0.3px;">Shop All New Arrivals →</a>
                </td>
              </tr>

              <!-- Footer -->
              <tr>
                <td style="background:#f9fafb;padding:20px 40px;text-align:center;border-top:1px solid #e5e7eb;">
                  <p style="margin:0 0 8px;font-size:12px;color:#6b7280;">You're receiving this because you're a valued DEALROOT customer.</p>
                  <p style="margin:0;font-size:11px;color:#9ca3af;">DEALROOT Beauty • Kanpur, India • <a href="${siteUrl}" style="color:#7c3aed;">dealroot.store</a></p>
                </td>
              </tr>
            </table>
          </td>
        </tr>
      </table>
    </div>`;

  // Plain-text alternative — bulk mail with HTML only scores worse with Gmail
  // and friends, which is where the "Delivery incomplete" deferrals come from.
  const textBody = [
    `${newProducts.length} new arrivals just dropped on DEALROOT`,
    "",
    ...newProducts.slice(0, 12).map((p, index) => `${index + 1}. ${p.title} — ${money(p.price)}`),
    "",
    `Shop all new arrivals: ${siteUrl}`,
  ].join("\n");

  // One bad address used to bounce (or hang) on its own; skip malformed ones
  // and remember every rejection so the status panel can show it.
  const recipients = customers
    .map((customer) => String(customer.email || "").trim())
    .filter((email) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email));

  let sent = 0;
  const failures = [];
  const BATCH_SIZE = 10;
  const BATCH_DELAY_MS = 2000;

  for (let i = 0; i < recipients.length; i += BATCH_SIZE) {
    const batch = recipients.slice(i, i + BATCH_SIZE);
    const results = await Promise.allSettled(
      batch.map((email) =>
        transporter.sendMail({
          from: `"DEALROOT Beauty" <${process.env.EMAIL_USER}>`,
          to: email,
          subject,
          html,
          text: textBody,
          replyTo: process.env.EMAIL_REPLY_TO || process.env.EMAIL_USER,
          // Gmail/Yahoo want a one-click unsubscribe on bulk mail; without it
          // campaigns get throttled or filed as spam.
          headers: {
            "List-Unsubscribe": `<${siteUrl}/account>, <mailto:${process.env.EMAIL_USER}?subject=unsubscribe>`,
            "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
          },
        })
      )
    );

    results.forEach((result, index) => {
      if (result.status === "fulfilled") {
        sent += 1;
      } else {
        failures.push({
          email: batch[index],
          error: String(result.reason?.message || result.reason || "send failed").slice(0, 200),
        });
      }
    });

    // Small delay between batches.
    if (i + BATCH_SIZE < recipients.length) {
      await new Promise((resolve) => setTimeout(resolve, BATCH_DELAY_MS));
    }
  }

  lastNewProductEmailFailures = failures;

  if (failures.length) {
    console.warn(
      `New product email: ${failures.length} failed — first: ${failures[0].email} (${failures[0].error})`
    );
  }

  lastNewProductEmailSent = new Date();
  lastNewProductEmailCount = sent;
  console.log(`New product email: ${sent}/${customers.length} sent (${newProducts.length} products)`);
  return sent;
}

// Send the newsletter in the background so the admin endpoint can respond
// instantly — batch-sending to dozens of customers over SMTP easily takes
// 30-60s, far beyond a normal HTTP request timeout.
async function runNewProductEmailJob(options = {}) {
  if (newProductEmailRunning) return;
  newProductEmailRunning = true;
  newProductEmailError = null;
  try {
    await sendNewProductEmails(options);
  } catch (error) {
    newProductEmailError = error.message;
    console.error("New product email job failed:", error.message);
  } finally {
    newProductEmailRunning = false;
  }
}

// Admin endpoint: manually trigger new product email.
// Responds immediately — the actual sending happens in the background.
app.post("/api/admin/new-product-email/run", requireAdmin, async (req, res) => {
  if (!marketingEmailsEnabled()) {
    return res.json({
      success: true,
      disabled: true,
      message:
        "Marketing emails are disabled — set MARKETING_EMAILS_ENABLED=true to send the new-arrivals newsletter",
    });
  }

  if (newProductEmailRunning) {
    return res.json({
      success: true,
      message: "Newsletter is already being sent — check the status below",
      running: true,
      sent: 0,
    });
  }

  const requestedHours = Number(req.body?.hours);
  const windowHours =
    Number.isFinite(requestedHours) && requestedHours > 0
      ? Math.min(Math.round(requestedHours), 24 * 90)
      : undefined;

  runNewProductEmailJob({ windowHours });

  res.json({
    success: true,
    windowHours: windowHours || newArrivalWindowHours,
    message: "Newsletter sending started — it will finish in the background (check status in a minute)",
    running: true,
    sent: 0,
  });
});

// Admin endpoint: check last send status.
app.get("/api/admin/new-product-email/status", requireAdmin, async (req, res) => {
  res.json({
    success: true,
    enabled: marketingEmailsEnabled(),
    lastSent: lastNewProductEmailSent,
    lastCount: lastNewProductEmailCount,
    running: newProductEmailRunning,
    error: newProductEmailError,
    failures: lastNewProductEmailFailures,
    windowHours: newArrivalWindowHours,
    nextRun: lastNewProductEmailSent
      ? new Date(lastNewProductEmailSent.getTime() + 24 * 60 * 60 * 1000)
      : null,
  });
});

// Auto-send every 24 hours.
function startNewProductEmailScheduler() {
  if (!marketingEmailsEnabled()) {
    console.log(
      "New product email scheduler skipped — marketing emails are disabled"
    );
    return;
  }

  // Run once after 5 minutes of server start (don't spam on cold start).
  setTimeout(() => {
    sendNewProductEmails().catch(() => {});
  }, 5 * 60 * 1000);
  // Then every 24 hours.
  setInterval(() => {
    sendNewProductEmails().catch(() => {});
  }, 24 * 60 * 60 * 1000);
  console.log("New product email scheduler started (every 24 hours)");
}

// ===================== RETURNS & REFUNDS =====================
const RETURN_REASONS = [
  "Product is defective / not working",
  "Item arrived damaged or broken",
  "Wrong item was delivered",
  "Product quality not as expected",
  "Missing parts / accessories",
  "Change of mind (no longer needed)",
];

const returnRequestSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    order: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Order",
      required: true,
      index: true,
    },
    orderNumber: { type: String, required: true, index: true },
    items: [
      {
        product: { type: mongoose.Schema.Types.ObjectId, ref: "Product" },
        title: { type: String, default: "" },
        quantity: { type: Number, default: 1 },
        price: { type: Number, default: 0 },
      },
    ],
    reason: { type: String, required: true },
    description: { type: String, default: "" },
    images: { type: [String], default: [] },
    video: { type: String, default: "" },
    upiId: { type: String, default: "" },
    expectedAmount: { type: Number, default: 0 },
    shippingFee: { type: Number, default: 0 },
    refundableAmount: { type: Number, default: 0 },
    status: {
      type: String,
      enum: ["pending", "approved", "rejected"],
      default: "pending",
      index: true,
    },
    deductionAmount: { type: Number, default: 0 },
    refundAmount: { type: Number, default: 0 },
    adminNote: { type: String, default: "" },
    rejectionReason: { type: String, default: "" },
    requestedAt: { type: Date, default: Date.now },
    processedAt: { type: Date, default: null },
  },
  { timestamps: true }
);

const ReturnRequest = mongoose.model("ReturnRequest", returnRequestSchema);

// Upload a return file (image or video) to Cloudinary without the 800x800
// image crop used for product photos.
const uploadReturnFile = (buffer, isVideo) =>
  new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream(
      {
        folder: "dealroot-returns",
        resource_type: isVideo ? "video" : "image",
        ...(isVideo
          ? {}
          : { transformation: [{ quality: "auto", fetch_format: "auto" }] }),
      },
      (error, result) => {
        if (error) return reject(error);
        resolve(result.secure_url);
      }
    );
    stream.end(buffer);
  });

async function sendRefundAppliedEmail(returnRequest, order, customerEmail) {
  if (process.env.ORDER_STATUS_EMAIL_DRY_RUN === "true") {
    console.log("[dry-run] Refund applied email → " + order.orderNumber);
    return;
  }

  const html =
    '<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;background:#fff;">\n' +
    '  <div style="background:#e21c48;padding:22px 28px;text-align:center;">\n' +
    '    <h1 style="color:#fff;margin:0;font-size:20px;">DEALROOT BEAUTY</h1>\n' +
    '    <p style="color:#ffe4e9;margin:6px 0 0;font-size:13px;">Return / Refund request received</p>\n' +
    "  </div>\n" +
    '  <div style="padding:28px;">\n' +
    '    <p style="font-size:14px;color:#333;">Hi ' +
    xmlEscape(order.customer?.name || "there") +
    ",</p>\n" +
    '    <p style="font-size:14px;color:#555;line-height:1.6;">We have received your return request for order <strong>' +
    order.orderNumber +
    "</strong>. Our team will review it within 1-2 business days.</p>\n" +
    '    <div style="background:#fff5f7;border:1px solid #ffd6de;border-radius:10px;padding:16px 20px;margin:18px 0;">\n' +
    '      <h3 style="margin:0 0 10px;font-size:15px;color:#e21c48;">Return summary</h3>\n' +
    '      <table style="width:100%;font-size:13px;color:#444;border-collapse:collapse;">\n' +
    "        <tr><td style='padding:4px 0;'>Order number</td><td style='text-align:right;font-weight:700;'>" +
    order.orderNumber +
    "</td></tr>\n" +
    "        <tr><td style='padding:4px 0;'>Return reason</td><td style='text-align:right;'>" +
    xmlEscape(returnRequest.reason) +
    "</td></tr>\n" +
    "        <tr><td style='padding:4px 0;'>Order total</td><td style='text-align:right;'>₹" +
    Number(returnRequest.expectedAmount || 0).toFixed(2) +
    "</td></tr>\n" +
    "        <tr><td style='padding:4px 0;'>Shipping fee (non-refundable)</td><td style='text-align:right;color:#c0392b;'>- ₹" +
    Number(returnRequest.shippingFee || 0).toFixed(2) +
    "</td></tr>\n" +
    "        <tr><td style='padding:4px 0;'>Amount refundable after approval</td><td style='text-align:right;font-weight:700;'>₹" +
    Number(returnRequest.refundableAmount || 0).toFixed(2) +
    "</td></tr>\n" +
    "        <tr><td style='padding:4px 0;'>Refund method</td><td style='text-align:right;'>UPI" +
    (returnRequest.upiId ? " (" + xmlEscape(returnRequest.upiId) + ")" : "") +
    "</td></tr>\n" +
    "      </table>\n" +
    "    </div>\n" +
    '    <p style="font-size:13px;color:#777;line-height:1.6;">Once your request is approved, you will receive a confirmation email with the exact deduction (if any) and the final amount to be refunded.</p>\n' +
    '    <a href="' +
    seoSiteUrl +
    '/account" style="display:block;text-align:center;background:#e21c48;color:#fff;text-decoration:none;padding:14px;border-radius:999px;font-size:14px;font-weight:700;">Track my return</a>\n' +
    '    <p style="font-size:12px;color:#999;margin-top:20px;line-height:1.6;text-align:center;">Questions? Reach us at dealroot.store@gmail.com or @Tom_andrew72 on Telegram.</p>\n' +
    "  </div>\n" +
    "</div>";

  await transporter.sendMail({
    from: '"DEALROOT Beauty" <' + process.env.EMAIL_USER + ">",
    to: customerEmail,
    subject: "🔄 Return request received — " + order.orderNumber,
    html,
  });
}

async function sendRefundApprovedEmail(returnRequest, order, customerEmail) {
  if (process.env.ORDER_STATUS_EMAIL_DRY_RUN === "true") {
    console.log("[dry-run] Refund approved email → " + order.orderNumber);
    return;
  }

  const refund = Number(returnRequest.refundAmount || 0);
  const deduction = Number(returnRequest.deductionAmount || 0);
  const expected = Number(returnRequest.expectedAmount || 0);

  const html =
    '<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;background:#fff;">\n' +
    '  <div style="background:#12805c;padding:22px 28px;text-align:center;">\n' +
    '    <h1 style="color:#fff;margin:0;font-size:20px;">DEALROOT BEAUTY</h1>\n' +
    '    <p style="color:#d8f5e9;margin:6px 0 0;font-size:13px;">Refund request has been accepted ✅</p>\n' +
    "  </div>\n" +
    '  <div style="padding:28px;">\n' +
    '    <p style="font-size:14px;color:#333;">Hi ' +
    xmlEscape(order.customer?.name || "there") +
    ",</p>\n" +
    '    <p style="font-size:14px;color:#555;line-height:1.6;">Good news! Your return request for order <strong>' +
    order.orderNumber +
    ' has been accepted.</strong> The refund will be processed to your UPI account within 3-5 business days.</p>\n' +
    '    <div style="background:#eefaf5;border:1px solid #b9e6d2;border-radius:10px;padding:16px 20px;margin:18px 0;">\n' +
    '      <h3 style="margin:0 0 10px;font-size:15px;color:#12805c;">Refund details</h3>\n' +
    '      <table style="width:100%;font-size:13px;color:#444;border-collapse:collapse;">\n' +
    "        <tr><td style='padding:4px 0;'>Order number</td><td style='text-align:right;font-weight:700;'>" +
    order.orderNumber +
    "</td></tr>\n" +
    "        <tr><td style='padding:4px 0;'>Return reason</td><td style='text-align:right;'>" +
    xmlEscape(returnRequest.reason) +
    "</td></tr>\n" +
    "        <tr><td style='padding:4px 0;'>Order total</td><td style='text-align:right;'>₹" +
    expected.toFixed(2) +
    "</td></tr>\n" +
    "        <tr><td style='padding:4px 0;'>Shipping fee (non-refundable)</td><td style='text-align:right;color:#c0392b;'>- ₹" +
    Number(returnRequest.shippingFee || 0).toFixed(2) +
    "</td></tr>\n" +
    "        <tr><td style='padding:4px 0;'>Extra deductions</td><td style='text-align:right;color:#c0392b;'>- ₹" +
    deduction.toFixed(2) +
    "</td></tr>\n" +
    "        <tr><td style='padding:4px 0;'>Amount to be refunded</td><td style='text-align:right;font-size:16px;font-weight:800;color:#12805c;'>₹" +
    refund.toFixed(2) +
    "</td></tr>\n" +
    "        <tr><td style='padding:4px 0;'>Refund method</td><td style='text-align:right;'>UPI" +
    (returnRequest.upiId ? " (" + xmlEscape(returnRequest.upiId) + ")" : "") +
    "</td></tr>\n" +
    (returnRequest.adminNote
      ? "        <tr><td style='padding:4px 0;'>Note</td><td style='text-align:right;'>" +
        xmlEscape(returnRequest.adminNote) +
        "</td></tr>\n"
      : "") +
    "      </table>\n" +
    "    </div>\n" +
    '    <p style="font-size:13px;color:#777;line-height:1.6;">If you have any questions about this refund, just reply to this email or reach us on Telegram at @Tom_andrew72.</p>\n' +
    '    <a href="' +
    seoSiteUrl +
    '/account" style="display:block;text-align:center;background:#12805c;color:#fff;text-decoration:none;padding:14px;border-radius:999px;font-size:14px;font-weight:700;">Track my return</a>\n' +
    "  </div>\n" +
    "</div>";

  await transporter.sendMail({
    from: '"DEALROOT Beauty" <' + process.env.EMAIL_USER + ">",
    to: customerEmail,
    subject: "✅ Refund request has been accepted — " + order.orderNumber,
    html,
  });
}

async function sendRefundRejectedEmail(returnRequest, order, customerEmail) {
  if (process.env.ORDER_STATUS_EMAIL_DRY_RUN === "true") {
    console.log("[dry-run] Refund rejected email → " + order.orderNumber);
    return;
  }

  const html =
    '<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;background:#fff;">\n' +
    '  <div style="background:#c0392b;padding:22px 28px;text-align:center;">\n' +
    '    <h1 style="color:#fff;margin:0;font-size:20px;">DEALROOT BEAUTY</h1>\n' +
    '    <p style="color:#fbdcd7;margin:6px 0 0;font-size:13px;">Return request update</p>\n' +
    "  </div>\n" +
    '  <div style="padding:28px;">\n' +
    '    <p style="font-size:14px;color:#333;">Hi ' +
    xmlEscape(order.customer?.name || "there") +
    ",</p>\n" +
    '    <p style="font-size:14px;color:#555;line-height:1.6;">We are sorry, but your return request for order <strong>' +
    order.orderNumber +
    " could not be approved.</p>\n" +
    '    <div style="background:#fdf0ee;border:1px solid #f2c4bd;border-radius:10px;padding:16px 20px;margin:18px 0;">\n' +
    '      <h3 style="margin:0 0 10px;font-size:15px;color:#c0392b;">Why?</h3>\n' +
    '      <p style="font-size:13px;color:#555;line-height:1.6;margin:0;">' +
    xmlEscape(returnRequest.rejectionReason || "Your request did not qualify for a return.") +
    "</p>\n" +
    "    </div>\n" +
    '    <p style="font-size:13px;color:#777;line-height:1.6;">If you believe this is a mistake, please contact us at dealroot.store@gmail.com or @Tom_andrew72 on Telegram and we will look into it.</p>\n' +
    "  </div>\n" +
    "</div>";

  await transporter.sendMail({
    from: '"DEALROOT Beauty" <' + process.env.EMAIL_USER + ">",
    to: customerEmail,
    subject: "❌ Return request update — " + order.orderNumber,
    html,
  });
}

// Customer: file a return/refund request (within 7 days, with photos/video + UPI).
app.post(
  "/api/returns",
  requireUser,
  returnUpload.fields([
    { name: "images", maxCount: 5 },
    { name: "video", maxCount: 1 },
  ]),
  async (req, res) => {
    try {
      const orderId = String(req.body?.orderId || "").trim();
      const reason = String(req.body?.reason || "").trim();
      const description = String(req.body?.description || "").trim();
      const upiId = String(req.body?.upiId || "").trim();

      if (!orderId) {
        return res.status(400).json({ success: false, message: "Order is required" });
      }
      if (!reason || !RETURN_REASONS.includes(reason)) {
        return res.status(400).json({ success: false, message: "Please choose a valid return reason" });
      }

      const order = await Order.findOne({ _id: orderId, user: req.user.userId });
      if (!order) {
        return res.status(404).json({ success: false, message: "Order not found" });
      }
      if (order.orderStatus === "cancelled") {
        return res.status(400).json({ success: false, message: "Cancelled orders cannot be returned" });
      }

      // A return only makes sense once the product has actually reached the
      // customer — this used to only check "cancelled" + 7 days since the
      // order was *placed*, which let a Packed/Shipped (undelivered) order
      // show a "Return / Refund" button before the customer ever received it.
      if (order.orderStatus !== "delivered") {
        return res.status(400).json({
          success: false,
          message: "Returns can only be requested after the order has been delivered.",
        });
      }

      const deliveredEntry = [...(order.statusHistory || [])]
        .reverse()
        .find((entry) => entry.status === "delivered");
      const deliveredAt = new Date(
        deliveredEntry?.at || order.updatedAt || order.createdAt || Date.now()
      ).getTime();

      const sevenDays = 7 * 24 * 60 * 60 * 1000;
      if (Date.now() - deliveredAt > sevenDays) {
        return res.status(400).json({
          success: false,
          message: "The 7-day return window (from delivery) has expired. Please contact support.",
        });
      }

      const existing = await ReturnRequest.findOne({
        order: order._id,
        status: { $in: ["pending", "approved"] },
      });
      if (existing) {
        return res.status(400).json({
          success: false,
          message: "A return request already exists for this order.",
        });
      }

      // Upload return photos + video to Cloudinary.
      const images = [];
      const files = req.files || {};
      for (const file of files.images || []) {
        try {
          const url = await uploadReturnFile(file.buffer, false);
          if (url) images.push(url);
        } catch (error) {
          console.error("Return image upload failed:", error.message);
        }
      }

      let video = "";
      const videoFile = (files.video || [])[0];
      if (videoFile) {
        try {
          video = await uploadReturnFile(videoFile.buffer, true);
        } catch (error) {
          console.error("Return video upload failed:", error.message);
        }
      }

      const user = await User.findById(req.user.userId);
      const customerEmail =
        String(order.customer?.email || "").trim() || user?.email || "";

      const returnRequest = await ReturnRequest.create({
        user: req.user.userId,
        order: order._id,
        orderNumber: order.orderNumber,
        items: (order.items || []).map((item) => ({
          product: item.product,
          title: item.title,
          quantity: item.quantity,
          price: item.price,
        })),
        reason,
        description,
        images,
        video,
        upiId,
        expectedAmount: Number(order.totalAmount || 0),
        shippingFee: Number(order.deliveryFee || 0),
        refundableAmount: Math.max(
          0,
          Number(order.totalAmount || 0) - Number(order.deliveryFee || 0)
        ),
      });

      // Emails: customer confirmation + owner notification.
      if (customerEmail) {
        sendRefundAppliedEmail(returnRequest, order, customerEmail).catch((e) =>
          console.error("Refund applied email failed:", e.message)
        );
      }
      if (process.env.ADMIN_EMAIL) {
        transporter
          .sendMail({
            from: '"DEALROOT Beauty" <' + process.env.EMAIL_USER + ">",
            to: process.env.ADMIN_EMAIL,
            subject: "🔄 New return request — " + order.orderNumber,
            html:
              '<div style="font-family:Arial,sans-serif;max-width:600px;margin:auto;"><h2 style="color:#e21c48;">New return request</h2>' +
              '<p>Order: <b>' +
              order.orderNumber +
              "</b></p><p>Reason: " +
              xmlEscape(reason) +
              "</p><p>Description: " +
              xmlEscape(description || "-") +
              "</p><p>Order total: ₹" +
              Number(order.totalAmount || 0).toFixed(2) +
              "</p><p>Shipping fee (non-refundable): -₹" +
              Number(order.deliveryFee || 0).toFixed(2) +
              "</p><p>Refundable after approval: ₹" +
              Math.max(0, Number(order.totalAmount || 0) - Number(order.deliveryFee || 0)).toFixed(2) +
              "</p><p>UPI: " +
              xmlEscape(upiId || "-") +
              '</p><p>Photos: ' +
              (images.length ? images.map((u) => '<a href="' + u + '">view</a>').join(" | ") : "none") +
              (video ? ' | <a href="' + video + '">video</a>' : "") +
              '</p><p>Review it in the admin panel: <a href="' +
              seoSiteUrl +
              '/#admin">DealRoot Admin</a></p></div>',
          })
          .catch((e) => console.error("Owner return email failed:", e.message));
      }

      res.json({
        success: true,
        message: "Return request submitted. We will review it within 1-2 days.",
        returnRequest,
      });
    } catch (error) {
      console.error("Return request failed:", error.message);
      res.status(500).json({ success: false, message: error.message || "Could not submit return request" });
    }
  }
);

// Customer: my return requests.
app.get("/api/returns/my", requireUser, async (req, res) => {
  try {
    const returns = await ReturnRequest.find({ user: req.user.userId })
      .sort({ requestedAt: -1 })
      .limit(20);
    res.json({ success: true, returns });
  } catch (error) {
    res.status(500).json({ success: false, message: "Could not load returns" });
  }
});

// Admin: all return requests.
app.get("/api/returns", requireAdmin, async (req, res) => {
  try {
    const returns = await ReturnRequest.find()
      .sort({ requestedAt: -1 })
      .limit(100)
      .populate(
        "order",
        "orderNumber totalAmount customer couponCode discountAmount cashbackCredited orderStatus"
      );
    res.json({ success: true, returns });
  } catch (error) {
    res.status(500).json({ success: false, message: "Could not load returns" });
  }
});

// Admin: approve a return with deduction + final refund amount.
app.post("/api/returns/:id/approve", requireAdmin, async (req, res) => {
  try {
    const deductionAmount = Math.max(0, Number(req.body?.deductionAmount) || 0);
    const refundAmount = Math.max(0, Number(req.body?.refundAmount) || 0);
    const adminNote = String(req.body?.adminNote || "").trim();

    const returnRequest = await ReturnRequest.findById(req.params.id);
    if (!returnRequest) {
      return res.status(404).json({ success: false, message: "Return request not found" });
    }
    if (returnRequest.status !== "pending") {
      return res.status(400).json({ success: false, message: "This request was already processed" });
    }
    if (refundAmount <= 0) {
      return res.status(400).json({ success: false, message: "Refund amount must be greater than 0" });
    }
    const maxRefund =
      Number(
        returnRequest.refundableAmount || returnRequest.expectedAmount || 0
      ) - deductionAmount;
    if (refundAmount > maxRefund) {
      return res.status(400).json({
        success: false,
        message: "Refund cannot exceed the refundable amount (order total minus non-refundable shipping fee) minus the deduction",
      });
    }

    returnRequest.status = "approved";
    returnRequest.deductionAmount = deductionAmount;
    returnRequest.refundAmount = refundAmount;
    returnRequest.adminNote = adminNote;
    returnRequest.processedAt = new Date();
    await returnRequest.save();

    // Restock every returned item — the products are physically back in
    // inventory once the return is approved (same behaviour as cancellation).
    for (const item of returnRequest.items || []) {
      if (!item.product || !Number.isInteger(item.quantity) || item.quantity < 1) {
        continue;
      }
      await Product.updateOne(
        { _id: item.product },
        { $inc: { stock: item.quantity } }
      );
    }

    const order = await Order.findById(returnRequest.order);

    // The order's coupon cashback (if it was already credited after
    // delivery) is clawed back now that the return is approved.
    if (order) {
      reverseOrderCashback(order).catch((error) =>
        console.error("Cashback reversal failed:", error.message)
      );

      // Same for the personal referral reward (both the buyer's and the
      // code owner's 50%), if it had already been credited.
      reverseReferralBonus(order).catch((error) =>
        console.error("Referral bonus reversal failed:", error.message)
      );
    }

    const customerEmail =
      String(order?.customer?.email || "").trim() ||
      (returnRequest.user
        ? (await User.findById(returnRequest.user).select("email"))?.email
        : "") ||
      "";

    if (customerEmail) {
      sendRefundApprovedEmail(returnRequest, order, customerEmail).catch((e) =>
        console.error("Refund approved email failed:", e.message)
      );
    }

    res.json({
      success: true,
      message: "Return approved — refund email sent to the customer.",
      returnRequest,
    });
  } catch (error) {
    console.error("Approve return failed:", error.message);
    res.status(500).json({ success: false, message: "Could not approve return" });
  }
});

// Admin: reject a return.
app.post("/api/returns/:id/reject", requireAdmin, async (req, res) => {
  try {
    const rejectionReason = String(req.body?.rejectionReason || "").trim();
    if (!rejectionReason) {
      return res.status(400).json({ success: false, message: "Please add a rejection reason" });
    }

    const returnRequest = await ReturnRequest.findById(req.params.id);
    if (!returnRequest) {
      return res.status(404).json({ success: false, message: "Return request not found" });
    }
    if (returnRequest.status !== "pending") {
      return res.status(400).json({ success: false, message: "This request was already processed" });
    }

    returnRequest.status = "rejected";
    returnRequest.rejectionReason = rejectionReason;
    returnRequest.processedAt = new Date();
    await returnRequest.save();

    const order = await Order.findById(returnRequest.order);
    const customerEmail =
      String(order?.customer?.email || "").trim() ||
      (returnRequest.user
        ? (await User.findById(returnRequest.user).select("email"))?.email
        : "") ||
      "";

    if (customerEmail) {
      sendRefundRejectedEmail(returnRequest, order, customerEmail).catch((e) =>
        console.error("Refund rejected email failed:", e.message)
      );
    }

    res.json({
      success: true,
      message: "Return rejected — the customer has been notified.",
      returnRequest,
    });
  } catch (error) {
    console.error("Reject return failed:", error.message);
    res.status(500).json({ success: false, message: "Could not reject return" });
  }
});

// One-time (per boot) backfill: assigns a personal referral code to every
// existing account that doesn't have one yet — new signups already get one
// at registration, so this only ever has work to do right after this
// feature first ships. Safe to run every boot since it only touches users
// missing the field.
async function backfillReferralCodes() {
  try {
    const missing = await User.find({
      $or: [{ referralCode: { $exists: false } }, { referralCode: "" }],
    }).select("name email");

    for (const user of missing) {
      user.referralCode = await generateReferralCode(user);
      await user.save();
    }

    if (missing.length > 0) {
      console.log(`Assigned referral codes to ${missing.length} existing customer(s)`);
    }
  } catch (error) {
    console.error("Referral code backfill failed:", error.message);
  }
}

// Selling prices are shown as plain rupees, so a leftover ₹399.9 / ₹98.64
// from an older calculation only confuses shoppers. Rounds every fractional
// price/MRP in the catalogue to the nearest rupee once per boot (idempotent:
// after the first pass nothing matches). MRP is kept at or above the price.
async function normalizeWholeRupeePrices() {
  try {
    const products = await Product.find({
      $expr: {
        $or: [
          { $ne: ["$price", { $floor: "$price" }] },
          { $ne: ["$mrp", { $floor: "$mrp" }] },
        ],
      },
    }).select("price mrp");

    for (const product of products) {
      const price = Math.max(0, Math.round(Number(product.price) || 0));
      const mrp = Math.max(price, Math.round(Number(product.mrp) || 0));

      product.price = price;
      product.mrp = mrp;
      await product.save();
    }

    if (products.length > 0) {
      console.log(`Rounded ${products.length} product price(s) to whole rupees`);
    }
  } catch (error) {
    console.error("Product price rounding failed:", error.message);
  }
}

const startMetaCapiRecoveryScheduler = () => {
  if (!getMetaCapiConfig().enabled) return;

  const runSweep = () => {
    retryPendingMetaPurchases({
      OrderModel: Order,
      PaymentSessionModel: PaymentSession,
    }).catch((err) =>
      console.error("Meta CAPI recovery sweep failed:", err.message)
    );
  };

  setTimeout(runSweep, 30 * 1000).unref?.();
  setInterval(runSweep, 30 * 60 * 1000).unref?.();
};

// A captured payment must never be lost. If the customer's browser never gets
// back to us after paying (UPI app switch, network drop, phone locked), the
// verify call never runs and — with no webhook configured — the money stays
// with Razorpay while no order exists. This sweep asks Razorpay directly about
// every unpaid session, then creates the missing order, or attaches the
// payment to the matching order the admin already created by hand.
const orderItemSignature = (items = []) =>
  [...items]
    .map((item) => `${String(item.product)}x${Number(item.quantity) || 0}`)
    .sort()
    .join("|");

const recoverUnclaimedRazorpayPayments = async () => {
  if (!razorpay) return;

  const now = Date.now();
  const sessions = await PaymentSession.find({
    status: "created",
    razorpayOrderId: { $nin: ["", null] },
    createdAt: { $lte: new Date(now - 5 * 60 * 1000) },
    $or: [
      { paymentReconciledAt: null },
      { paymentReconciledAt: { $lte: new Date(now - 60 * 60 * 1000) } },
    ],
  })
    // Newest first: a real captured payment is always recent, while old
    // abandoned checkouts only need a slow catch-up. Sessions expire after 7
    // days, so the backlog stays bounded.
    .sort({ createdAt: -1 })
    .limit(25);

  for (const session of sessions) {
    try {
      const listed = await getRazorpay().orders.fetchPayments(
        session.razorpayOrderId
      );
      const captured = (listed?.items || []).find(
        (entry) =>
          entry.status === "captured" &&
          entry.captured === true &&
          Number(entry.amount) === Number(session.amountInPaise)
      );

      if (!captured) {
        await PaymentSession.updateOne(
          { _id: session._id, status: "created" },
          { $set: { paymentReconciledAt: new Date() } }
        );
        continue;
      }

      const payment = await getCapturedRazorpayPayment({
        razorpayOrderId: session.razorpayOrderId,
        razorpayPaymentId: captured.id,
        amountInPaise: session.amountInPaise,
        maxWaitMs: 1000,
      });

      // The admin may already have created this order by hand (the customer
      // called when it didn't show up), so look for that order first instead of
      // creating a duplicate. Same buyer, same total and same items only.
      const signature = orderItemSignature(session.items);
      const candidates = session.user
        ? await Order.find({
            user: session.user,
            totalAmount: session.totalAmount,
            razorpayPaymentId: "",
            createdAt: {
              $gte: new Date(
                new Date(session.createdAt).getTime() - 10 * 60 * 1000
              ),
            },
          }).sort({ createdAt: 1 })
        : [];

      const matchingOrder = candidates.find(
        (order) => orderItemSignature(order.items) === signature
      );

      if (matchingOrder) {
        const isCodOrder = matchingOrder.paymentMethod === "cod";
        matchingOrder.razorpayOrderId = session.razorpayOrderId;
        matchingOrder.razorpayPaymentId = payment.id;
        matchingOrder.paymentCapturedAt = new Date();
        matchingOrder.paymentStatus = isCodOrder ? "partially_paid" : "paid";

        if (isCodOrder) {
          matchingOrder.deliveryChargePaid = true;
          matchingOrder.deliveryChargeAmount = session.payableNow;
          matchingOrder.codAmount = session.codAmount;
        }

        await matchingOrder.save();

        session.status = "paid";
        session.razorpayPaymentId = payment.id;
        session.order = matchingOrder._id;
        session.paymentReconciledAt = new Date();
        await session.save();

        console.log(
          `Recovered Razorpay payment ${payment.id} onto order ${matchingOrder.orderNumber}`
        );
        sendOrderEmails(matchingOrder).catch((error) =>
          console.error("Recovered order email failed:", error.message)
        );
        continue;
      }

      const order = await finaliseRazorpayPayment({
        paymentSessionRecord: session,
        payment,
        razorpaySignature: "",
      });

      await PaymentSession.updateOne(
        { _id: session._id },
        { $set: { paymentReconciledAt: new Date() } }
      );

      console.log(
        `Recovered Razorpay payment ${payment.id} as order ${order?.orderNumber || session.orderNumber}`
      );
    } catch (error) {
      await PaymentSession.updateOne(
        { _id: session._id },
        { $set: { paymentReconciledAt: new Date() } }
      ).catch(() => {});
      console.error(
        `Razorpay payment recovery failed for session ${session._id}:`,
        error.message
      );
    }
  }
};

const startRazorpayRecoveryScheduler = () => {
  if (!razorpay) return;

  const runSweep = () =>
    recoverUnclaimedRazorpayPayments().catch((error) =>
      console.error("Razorpay recovery sweep failed:", error.message)
    );

  setTimeout(runSweep, 60 * 1000).unref?.();
  setInterval(runSweep, 10 * 60 * 1000).unref?.();
};

const startServer = async () => {
  try {
    await mongoose.connect(process.env.MONGODB_URI);
    await LoginOtp.init();
    console.log("MongoDB connected");

    await ensureDefaultPublicCoupons(Coupon).catch((err) =>
      console.error("Default public coupon seed failed:", err.message)
    );
    backfillReferralCodes();
    normalizeWholeRupeePrices();
    startCartRecoveryScheduler();
    startNewProductEmailScheduler();
    startDropshipSyncScheduler();
    startMetaCapiRecoveryScheduler();
    startRazorpayRecoveryScheduler();
    startBusinessAgentScheduler();

    try {
      const count = await Category.countDocuments();

      if (count === 0) {
        await Category.insertMany([
          { name: "Makeup", emoji: "💄", color: "#FFE4EC" },
          { name: "Skincare", emoji: "✨", color: "#E4F3FF" },
          { name: "Haircare", emoji: "🧴", color: "#FFF1D8" },
          { name: "Fragrance", emoji: "🌸", color: "#EEE9FF" },
          { name: "Bath & Body", emoji: "🫧", color: "#E2F8F0" },
        ]);
      }
    } catch (error) {
      console.error("Could not seed categories:", error.message);
    }



    app.listen(PORT, () => {
      console.log(`DEALROOT backend running on ${PORT}`);
    });
  } catch (error) {
    console.error("Server startup failed:", error.message);
    process.exit(1);
  }
};

startServer();