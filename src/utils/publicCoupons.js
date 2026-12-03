/**
 * Maps active Coupon documents into safe public offer objects for Cart/Checkout
 * without leaking per-user usage emails or assigned referral emails.
 *
 * Only DEAL80 and SAVE5 are ever shown as public offers. Every other coupon —
 * private, assigned, staff-only, recovery and any future code — stays out of
 * this list while still working when a customer types it into the checkout
 * coupon box.
 */
const PUBLIC_COUPON_CODES = ["DEAL80", "SAVE5"];

const AUTO_CASHBACK_MIN_SUBTOTAL = 500;
const AUTO_CASHBACK_PERCENT = 5;

const calculateAutoCashback = (subtotal) => {
  const amount = Number(subtotal) || 0;
  if (amount < AUTO_CASHBACK_MIN_SUBTOTAL) return 0;
  return Math.round((amount * AUTO_CASHBACK_PERCENT) / 100);
};

// Permanent public promo coupons ensured to exist in MongoDB on boot so
// checkout always shows them unless the admin explicitly disables/edits them.
const DEFAULT_PUBLIC_COUPONS = [
  {
    code: "SAVE5",
    discountType: "percentage",
    discountValue: 5,
    minimumOrder: 499,
    maximumDiscount: 150,
    paymentModes: ["prepaid"],
    expiryDate: null,
    active: true,
    assignedUserEmail: "",
    referralBonus: 0,
    maxUses: null,
  },
];

const ensureDefaultPublicCoupons = async (CouponModel) => {
  if (!CouponModel) return [];

  const created = [];
  for (const defaults of DEFAULT_PUBLIC_COUPONS) {
    const existing = await CouponModel.findOne({ code: defaults.code });
    if (existing) continue;

    try {
      const doc = await CouponModel.create(defaults);
      created.push(doc);
    } catch (err) {
      if (err?.code !== 11000) throw err;
    }
  }
  return created;
};
const couponAllowedPaymentModes = (coupon) => {
  const configured = Array.isArray(coupon?.paymentModes)
    ? coupon.paymentModes.map((mode) => String(mode).toLowerCase())
    : [];
  const modes = ["cod", "prepaid"].filter((mode) => configured.includes(mode));
  return modes.length ? modes : ["cod", "prepaid"];
};

const formatPublicCoupons = (coupons = [], customerEmail = "", now = new Date()) => {
  const normalizedEmail = String(customerEmail || "").trim().toLowerCase();

  return (Array.isArray(coupons) ? coupons : [])
    .filter((coupon) => {
      if (!coupon || coupon.active === false) return false;
      const code = String(coupon.code || "").trim().toUpperCase();
      if (!PUBLIC_COUPON_CODES.includes(code)) return false;
      if (coupon.expiryDate && new Date(coupon.expiryDate) <= now) return false;
      if (String(coupon.assignedUserEmail || "").trim()) return false;

      if (coupon.maxUses && normalizedEmail) {
        const entry = (coupon.perUserUsage || []).find(
          (u) => String(u?.email || "").trim().toLowerCase() === normalizedEmail
        );
        if ((entry?.count || 0) >= coupon.maxUses) return false;
      }
      return true;
    })
    .map((coupon) => ({
      _id: String(coupon._id || coupon.code),
      code: String(coupon.code || "").trim().toUpperCase(),
      discountType: coupon.discountType === "flat" ? "flat" : "percentage",
      discountValue: Math.max(0, Number(coupon.discountValue) || 0),
      minimumOrder: Math.max(0, Number(coupon.minimumOrder) || 0),
      maximumDiscount: Math.max(0, Number(coupon.maximumDiscount) || 0),
      paymentModes: couponAllowedPaymentModes(coupon),
    }));
};

module.exports = {
  AUTO_CASHBACK_MIN_SUBTOTAL,
  AUTO_CASHBACK_PERCENT,
  DEFAULT_PUBLIC_COUPONS,
  PUBLIC_COUPON_CODES,
  calculateAutoCashback,
  couponAllowedPaymentModes,
  ensureDefaultPublicCoupons,
  formatPublicCoupons,
};
