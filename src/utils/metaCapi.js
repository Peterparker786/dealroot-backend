const crypto = require("crypto");

// Meta Graph API v27.0 (Nov 2026 release — longest supported window).
const DEFAULT_META_API_VERSION = "v27.0";
const DEFAULT_STORE_PUBLIC_URL = "https://www.dealroot.store";
const CLAIM_LEASE_MS = 2 * 60 * 1000;
const REQUEST_TIMEOUT_MS = 8000;
const inFlightEventIds = new Set();
const PURCHASE_ORDER_STATUSES = ["placed", "confirmed", "packed", "shipped", "delivered"];

// Only purchases explicitly queued by a new, successful storefront checkout
// are eligible. Existing records are not backfilled when CAPI is enabled.
const isEligibleMetaPurchaseOrder = (order) => {
  if (!order?.metaPurchaseEligibleAt || !PURCHASE_ORDER_STATUSES.includes(order.orderStatus)) return false;
  const eligibleAt = new Date(order.metaPurchaseEligibleAt).getTime();
  if (!Number.isFinite(eligibleAt) || eligibleAt > Date.now() || eligibleAt < Date.now() - 48 * 60 * 60 * 1000) return false;
  if (order.paymentMethod === "razorpay") return order.paymentStatus === "paid";
  if (order.paymentMethod !== "cod") return false;
  if (order.paymentStatus === "paid" || order.paymentStatus === "partially_paid") return true;
  return order.paymentStatus === "pending" && Number(order.deliveryFee) === 0;
};

const roundMoney = (amount) =>
  Math.round((Number(amount || 0) + Number.EPSILON) * 100) / 100;

const sha256Normalized = (value) => {
  const clean = String(value ?? "").trim().toLowerCase();
  if (!clean) return null;
  return crypto.createHash("sha256").update(clean, "utf8").digest("hex");
};

const normalizePhoneForMeta = (phone) => {
  const digits = String(phone || "").replace(/\D/g, "");
  if (!digits) return "";
  if (digits.length === 10) return `91${digits}`;
  if (digits.length === 11 && digits.startsWith("0")) {
    return `91${digits.slice(1)}`;
  }
  return digits;
};

const normalizeGeoForMeta = (value) =>
  String(value || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");

const splitCustomerName = (fullName) => {
  const parts = String(fullName || "")
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (!parts.length) return { fn: "", ln: "" };
  return {
    fn: parts[0].replace(/[^\p{L}]/gu, ""),
    ln: parts.slice(1).join("").replace(/[^\p{L}]/gu, ""),
  };
};

const extractCatalogItemId = (item) =>
  String(
    item?.product?._id ||
      item?.product?.id ||
      (item?.product ? item.product : "") ||
      item?.productId ||
      item?.id ||
      item?._id ||
      ""
  ).trim();

const buildPurchaseEventId = (orderNumberOrId) => {
  const clean = String(orderNumberOrId || "").trim();
  return clean ? `purchase_${clean}` : "";
};

/**
 * Matches frontend computeOrderRevenueValue:
 * Purchase revenue = net order value payable by the customer including shipping,
 * minus any wallet store-credit redeemed (coupons grant post-delivery cashback
 * so order.totalAmount stays full price at checkout).
 */
const computeOrderRevenueValue = (order) => {
  if (!order || typeof order !== "object") return 0;
  const grossTotal = Number(order.totalAmount);
  if (!Number.isFinite(grossTotal)) return 0;
  const walletUsed = Math.max(0, Number(order.walletUsed) || 0);
  return Math.max(0, roundMoney(grossTotal - walletUsed));
};

const getMetaCapiConfig = () => {
  const pixelId = String(process.env.META_PIXEL_ID || "").trim();
  const accessToken = String(process.env.META_CAPI_ACCESS_TOKEN || "").trim();
  const rawVersion = String(
    process.env.META_API_VERSION || DEFAULT_META_API_VERSION
  ).trim();
  const apiVersion = /^v\d+\.\d+$/.test(rawVersion)
    ? rawVersion
    : DEFAULT_META_API_VERSION;
  const testEventCode = String(process.env.META_TEST_EVENT_CODE || "").trim();
  const storePublicUrl = String(
    process.env.STORE_PUBLIC_URL || DEFAULT_STORE_PUBLIC_URL
  )
    .trim()
    .replace(/\/+$/, "");

  return {
    pixelId,
    accessToken,
    apiVersion,
    testEventCode,
    storePublicUrl,
    enabled: Boolean(/^\d+$/.test(pixelId) && accessToken),
  };
};

const extractClientIpFromRequest = (req) => {
  if (!req) return "";
  const forwarded = String(req.headers?.["x-forwarded-for"] || "")
    .split(",")[0]
    .trim();
  const candidate = forwarded || String(req.ip || "").trim();
  if (!candidate || candidate === "::1" || candidate === "127.0.0.1") {
    return "";
  }
  return candidate.replace(/^::ffff:/, "");
};

const sanitizeTrackingInput = (rawTracking = {}, req = null) => {
  const fbp = String(rawTracking?.fbp || "").trim();
  const fbc = String(rawTracking?.fbc || "").trim();
  const rawUrl = String(rawTracking?.eventSourceUrl || "").trim();
  let eventSourceUrl = "";
  if (/^https?:\/\//i.test(rawUrl)) {
    eventSourceUrl = rawUrl.slice(0, 500);
  }
  const clientIpAddress = extractClientIpFromRequest(req);
  const clientUserAgent = String(req?.headers?.["user-agent"] || "").trim();

  return {
    ...(fbp ? { fbp: fbp.slice(0, 200) } : {}),
    ...(fbc ? { fbc: fbc.slice(0, 200) } : {}),
    ...(eventSourceUrl ? { eventSourceUrl } : {}),
    ...(clientIpAddress ? { clientIpAddress: clientIpAddress.slice(0, 100) } : {}),
    ...(clientUserAgent ? { clientUserAgent: clientUserAgent.slice(0, 500) } : {}),
  };
};

const buildMetaUserData = (order, tracking = {}) => {
  const customer = order?.customer || {};
  const userData = {};

  const em = sha256Normalized(customer.email);
  if (em) userData.em = [em];

  const ph = sha256Normalized(normalizePhoneForMeta(customer.phone));
  if (ph) userData.ph = [ph];

  const { fn, ln } = splitCustomerName(customer.name);
  const fnHash = sha256Normalized(fn);
  const lnHash = sha256Normalized(ln);
  if (fnHash) userData.fn = [fnHash];
  if (lnHash) userData.ln = [lnHash];

  const ct = sha256Normalized(normalizeGeoForMeta(customer.city));
  if (ct) userData.ct = [ct];

  const st = sha256Normalized(normalizeGeoForMeta(customer.state));
  if (st) userData.st = [st];

  const zp = sha256Normalized(String(customer.pincode || "").replace(/\D/g, ""));
  if (zp) userData.zp = [zp];

  userData.country = [sha256Normalized("in")];

  if (order?.user) {
    const ext = sha256Normalized(String(order.user));
    if (ext) userData.external_id = [ext];
  }

  if (tracking.clientIpAddress) {
    userData.client_ip_address = tracking.clientIpAddress;
  }
  if (tracking.clientUserAgent) {
    userData.client_user_agent = tracking.clientUserAgent;
  }
  if (tracking.fbp) userData.fbp = tracking.fbp;
  if (tracking.fbc) userData.fbc = tracking.fbc;

  return userData;
};

const buildPurchaseCapiPayload = (order, tracking = {}, config = getMetaCapiConfig()) => {
  const orderNumber = String(order?.orderNumber || order?._id || "").trim();
  const eventId = buildPurchaseEventId(orderNumber);

  const paidItems = (Array.isArray(order?.items) ? order.items : []).filter(
    (item) => !item?.freeGift && !item?.isFreeGift
  );

  const contents = paidItems
    .map((item) => {
      const id = extractCatalogItemId(item);
      if (!id) return null;
      return {
        id,
        quantity: Math.max(1, Number(item.quantity) || 1),
        item_price: roundMoney(Number(item.price) || 0),
      };
    })
    .filter(Boolean);

  const contentIds = [...new Set(contents.map((item) => item.id))];
  const numItems = contents.reduce((sum, item) => sum + item.quantity, 0);
  const revenueValue = computeOrderRevenueValue(order);

  const rawTime = order?.paymentCapturedAt || order?.createdAt || Date.now();
  const eventTime = Math.floor(new Date(rawTime).getTime() / 1000);

  const eventPayload = {
    event_name: "Purchase",
    event_time: Number.isFinite(eventTime) ? eventTime : Math.floor(Date.now() / 1000),
    event_id: eventId,
    action_source: "website",
    event_source_url: tracking.eventSourceUrl || `${config.storePublicUrl}/`,
    user_data: buildMetaUserData(order, tracking),
    custom_data: {
      currency: "INR",
      value: revenueValue,
      content_type: "product",
      ...(contentIds.length ? { content_ids: contentIds, contents } : {}),
      num_items: numItems || 1,
      order_id: orderNumber,
    },
  };

  const body = {
    data: [eventPayload],
    ...(config.testEventCode ? { test_event_code: config.testEventCode } : {}),
  };

  return { eventId, body };
};

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const sendMetaCapiRequest = async ({
  config,
  body,
  fetchImpl = global.fetch,
  maxAttempts = 3,
}) => {
  const endpoint = `https://graph.facebook.com/${config.apiVersion}/${config.pixelId}/events`;
  let lastError = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      const fetchOptions = {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${config.accessToken}`,
        },
        body: JSON.stringify(body),
      };
      if (typeof AbortSignal?.timeout === "function") {
        fetchOptions.signal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
      }
      const response = await fetchImpl(endpoint, fetchOptions);

      const responseData = await response.json().catch(() => ({}));
      if (response.ok) {
        if (Number(responseData?.events_received) > 0) {
          return { ok: true, status: response.status, responseData };
        }
        return { ok: false, status: response.status, error: "Meta did not acknowledge any events", responseData };
      }

      const isTransient = response.status === 429 || response.status >= 500;
      lastError = new Error(
        responseData?.error?.message || `Meta CAPI HTTP ${response.status}`
      );
      if (!isTransient || attempt >= maxAttempts) {
        return {
          ok: false,
          status: response.status,
          error: lastError.message,
          responseData,
        };
      }
    } catch (error) {
      lastError = error;
      if (attempt >= maxAttempts) {
        return { ok: false, status: 0, error: error.message };
      }
    }

    await sleep(300 * attempt * attempt);
  }

  return {
    ok: false,
    status: 0,
    error: lastError?.message || "Meta CAPI request failed",
  };
};

/**
 * Scrub potentially sensitive tokens/emails before saving non-PII diagnostic text.
 */
const scrubErrorSummary = (msg) =>
  String(msg || "Meta CAPI request failed")
    .replace(/EA[A-Za-z0-9]{10,}/g, "[REDACTED]")
    .slice(0, 200);

/**
 * Sends a deduplicated server-side Meta Purchase event after an order is
 * confirmed. Uses a 2-minute lease (`metaPurchaseClaimedAt`) so crashes
 * mid-request automatically become recoverable on webhook/recovery retries,
 * and sets `metaPurchaseSentAt` only after Meta acknowledges HTTP 2xx.
 * Never throws — Meta API outages must never break checkout.
 */
const sendPurchaseConversionForOrder = async ({
  order,
  tracking = {},
  OrderModel = null,
  fetchImpl = global.fetch,
}) => {
  try {
    if (!order) return { sent: false, reason: "missing_order" };

    const config = getMetaCapiConfig();
    if (!config.enabled) {
      return { sent: false, reason: "not_configured" };
    }

    if (!isEligibleMetaPurchaseOrder(order)) {
      return { sent: false, reason: "not_eligible" };
    }

    const { eventId, body } = buildPurchaseCapiPayload(order, tracking, config);
    if (!eventId) {
      return { sent: false, reason: "missing_order_id" };
    }

    if (order.metaPurchaseSentAt || inFlightEventIds.has(eventId)) {
      return { sent: false, reason: "already_sent", eventId };
    }

    let claimedInDb = false;
    if (OrderModel && order._id) {
      const now = new Date();
      const staleBefore = new Date(now.getTime() - CLAIM_LEASE_MS);
      const claim = await OrderModel.updateOne(
        {
          _id: order._id,
          metaPurchaseSentAt: null,
          $or: [
            { metaPurchaseClaimedAt: null },
            { metaPurchaseClaimedAt: { $exists: false } },
            { metaPurchaseClaimedAt: { $lte: staleBefore } },
          ],
        },
        {
          $set: {
            metaPurchaseClaimedAt: now,
            metaPurchaseEventId: eventId,
          },
          $inc: { metaPurchaseAttempts: 1 },
        }
      );
      if (claim.matchedCount === 0) {
        return { sent: false, reason: "already_claimed", eventId };
      }
      claimedInDb = true;
    }

    inFlightEventIds.add(eventId);
    try {
      const result = await sendMetaCapiRequest({ config, body, fetchImpl });
      if (!result.ok) {
        if (claimedInDb && OrderModel && order._id) {
          await OrderModel.updateOne(
            { _id: order._id, metaPurchaseEventId: eventId },
            {
              $set: {
                metaPurchaseClaimedAt: null,
                metaPurchaseLastError: scrubErrorSummary(result.error),
              },
            }
          ).catch(() => {});
        }
        console.error(
          `Meta CAPI Purchase failed for ${order.orderNumber || eventId}: ${scrubErrorSummary(result.error)}`
        );
        return { sent: false, reason: "api_error", eventId, error: result.error };
      }

      if (claimedInDb && OrderModel && order._id) {
        await OrderModel.updateOne(
          { _id: order._id, metaPurchaseEventId: eventId },
          {
            $set: {
              metaPurchaseSentAt: new Date(),
              metaPurchaseClaimedAt: null,
              metaPurchaseLastError: "",
            },
          }
        ).catch(() => {});
      }

      console.info("Meta CAPI Purchase acknowledged (events_received=" + Number(result.responseData.events_received) + ")");
      return {
        sent: true,
        eventId,
        eventsReceived: result.responseData.events_received,
      };
    } finally {
      inFlightEventIds.delete(eventId);
    }
  } catch (error) {
    console.error("Meta CAPI unexpected error:", error.message);
    return { sent: false, reason: "unexpected_error", error: error.message };
  }
};

/**
 * Retries unsent Purchase conversions (e.g. after a process crash or transient
 * Meta Graph API outage) within Meta's 48-hour reliability window.
 */
const retryPendingMetaPurchases = async ({
  OrderModel,
  PaymentSessionModel = null,
  maxAgeHours = 48,
  maxAttempts = 5,
  limit = 10,
  fetchImpl = global.fetch,
} = {}) => {
  const config = getMetaCapiConfig();
  if (!config.enabled || !OrderModel) {
    return { checked: 0, sent: 0 };
  }

  const cutoff = new Date(Date.now() - maxAgeHours * 60 * 60 * 1000);
  const staleBefore = new Date(Date.now() - CLAIM_LEASE_MS);

  const pendingOrders = await OrderModel.find({
    metaPurchaseEligibleAt: { $gte: cutoff, $lte: new Date() },
    metaPurchaseSentAt: null,
    metaPurchaseAttempts: { $lt: maxAttempts },
    orderStatus: { $in: PURCHASE_ORDER_STATUSES },
    $and: [{ $or: [
      { paymentMethod: "razorpay", paymentStatus: "paid" },
      { paymentMethod: "cod", paymentStatus: { $in: ["paid", "partially_paid"] } },
      { paymentMethod: "cod", paymentStatus: "pending", deliveryFee: 0 },
    ] }],
    $or: [
      { metaPurchaseClaimedAt: null },
      { metaPurchaseClaimedAt: { $exists: false } },
      { metaPurchaseClaimedAt: { $lte: staleBefore } },
    ],
  })
    .sort({ createdAt: -1 })
    .limit(limit);

  let sentCount = 0;
  for (const order of pendingOrders) {
    let tracking = {};
    if (PaymentSessionModel && order._id) {
      const sessionDoc = await PaymentSessionModel.findOne({ order: order._id })
        .select("metaTracking")
        .lean()
        .catch(() => null);
      if (sessionDoc?.metaTracking) {
        tracking = Object.fromEntries(
          Object.entries(sessionDoc.metaTracking).filter(([, v]) => Boolean(v))
        );
      }
    }

    const res = await sendPurchaseConversionForOrder({
      order,
      tracking,
      OrderModel,
      fetchImpl,
    });
    if (res.sent) sentCount += 1;
  }

  return { checked: pendingOrders.length, sent: sentCount };
};

module.exports = {
  CLAIM_LEASE_MS,
  buildMetaUserData,
  buildPurchaseCapiPayload,
  buildPurchaseEventId,
  computeOrderRevenueValue,
  extractCatalogItemId,
  getMetaCapiConfig,
  isEligibleMetaPurchaseOrder,
  normalizePhoneForMeta,
  retryPendingMetaPurchases,
  sanitizeTrackingInput,
  scrubErrorSummary,
  sendMetaCapiRequest,
  sendPurchaseConversionForOrder,
  sha256Normalized,
};
