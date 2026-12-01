/**
 * Maps active Coupon documents into safe public offer objects for Cart/Checkout
 * without leaking per-user usage emails or assigned referral emails.
 *
 * Only DEAL80 is ever shown as a public offer. Every other coupon — private,
 * assigned, staff-only and any future code — stays out of this list while
 * still working when a customer types it into the checkout coupon box.
 */
const PUBLIC_COUPON_CODES = ["DEAL80"];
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
  couponAllowedPaymentModes,
  formatPublicCoupons,
  PUBLIC_COUPON_CODES,
};
