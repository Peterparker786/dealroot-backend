const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");

const {
  CLAIM_LEASE_MS,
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
  sendPurchaseConversionForOrder,
  sha256Normalized,
} = require("../src/utils/metaCapi");
const {
  calculateAutoCashback,
  DEFAULT_PUBLIC_COUPONS,
  ensureDefaultPublicCoupons,
  formatPublicCoupons,
} = require("../src/utils/publicCoupons");

const sha256 = (val) =>
  crypto.createHash("sha256").update(String(val), "utf8").digest("hex");

test("extractCatalogItemId prioritizes product._id / product over order line _id", () => {
  assert.equal(
    extractCatalogItemId({
      _id: "order_subdoc_999",
      product: "69aa11223344556677889900",
    }),
    "69aa11223344556677889900"
  );
  assert.equal(
    extractCatalogItemId({
      _id: "order_subdoc_999",
      product: { _id: "69bb11223344556677889911" },
    }),
    "69bb11223344556677889911"
  );
  assert.equal(
    extractCatalogItemId({ id: "69cc11223344556677889922" }),
    "69cc11223344556677889922"
  );
});

test("computeOrderRevenueValue matches DEALROOT policy across all payment flows", () => {
  // Partial COD example from user report: ₹198 product + ₹9 online delivery = ₹207 total
  assert.equal(
    computeOrderRevenueValue({
      orderNumber: "DR-1796094805117-9242",
      paymentMethod: "cod",
      deliveryChargePaid: true,
      deliveryChargeAmount: 9,
      codAmount: 198,
      totalAmount: 207,
      walletUsed: 0,
    }),
    207
  );

  // Full prepaid order with ₹0 wallet
  assert.equal(
    computeOrderRevenueValue({
      paymentMethod: "razorpay",
      totalAmount: 558,
      walletUsed: 0,
    }),
    558
  );

  // Full COD (free delivery)
  assert.equal(
    computeOrderRevenueValue({
      paymentMethod: "cod",
      deliveryChargePaid: false,
      totalAmount: 299,
      codAmount: 299,
      walletUsed: 0,
    }),
    299
  );

  // Prepaid with wallet redemption (₹359 total, ₹100 wallet credit -> ₹259 net cash)
  assert.equal(
    computeOrderRevenueValue({
      paymentMethod: "razorpay",
      totalAmount: 359,
      walletUsed: 100,
    }),
    259
  );

  // Coupon order (cashback credited post-delivery, full ₹500 charged)
  assert.equal(
    computeOrderRevenueValue({
      paymentMethod: "razorpay",
      couponCode: "DEAL80",
      discountAmount: 400,
      totalAmount: 500,
      walletUsed: 0,
    }),
    500
  );
});

test("buildPurchaseCapiPayload hashes user PII, formats phone with 91, and strips free gifts", () => {
  const order = {
    _id: "ord_mongo_1",
    orderNumber: "DR-1796094805117-9242",
    user: "user_123",
    customer: {
      name: "Harsh Mishra",
      email: "  Harsh@Example.COM ",
      phone: "9876543210",
      city: "Kanpur",
      state: "Uttar Pradesh",
      pincode: "208001",
    },
    items: [
      {
        _id: "line_subdoc_1",
        product: "69aa00000000000000000001",
        price: 198,
        quantity: 1,
        freeGift: false,
      },
      {
        _id: "line_subdoc_gift",
        product: "69aa00000000000000000099",
        price: 0,
        quantity: 1,
        freeGift: true,
      },
    ],
    totalAmount: 207,
    walletUsed: 0,
    paymentCapturedAt: "2026-12-01T03:14:00.000Z",
  };

  const tracking = {
    fbp: "fb.1.1700000000.12345",
    fbc: "fb.1.1700000000.AbCdEf",
    eventSourceUrl: "https://www.dealroot.store/",
    clientIpAddress: "203.0.113.10",
    clientUserAgent: "Mozilla/5.0",
  };

  const { eventId, body } = buildPurchaseCapiPayload(order, tracking, {
    pixelId: "1709920297318752",
    accessToken: "secret",
    apiVersion: "v22.0",
    testEventCode: "TEST39563",
    storePublicUrl: "https://www.dealroot.store",
  });

  assert.equal(eventId, "purchase_DR-1796094805117-9242");
  assert.equal(body.test_event_code, "TEST39563");
  assert.equal(body.data.length, 1);

  const ev = body.data[0];
  assert.equal(ev.event_name, "Purchase");
  assert.equal(ev.event_id, "purchase_DR-1796094805117-9242");
  assert.equal(ev.action_source, "website");
  assert.equal(ev.custom_data.value, 207);
  assert.equal(ev.custom_data.currency, "INR");
  assert.equal(ev.custom_data.order_id, "DR-1796094805117-9242");
  assert.deepEqual(ev.custom_data.content_ids, ["69aa00000000000000000001"]);
  assert.deepEqual(ev.custom_data.contents, [
    { id: "69aa00000000000000000001", quantity: 1, item_price: 198 },
  ]);
  assert.equal(ev.custom_data.num_items, 1);

  assert.equal(normalizePhoneForMeta("09876543210"), "919876543210");
  assert.equal(ev.user_data.em[0], sha256("harsh@example.com"));
  assert.equal(ev.user_data.ph[0], sha256("919876543210"));
  assert.equal(ev.user_data.fn[0], sha256("harsh"));
  assert.equal(ev.user_data.ln[0], sha256("mishra"));
  assert.equal(ev.user_data.ct[0], sha256("kanpur"));
  assert.equal(ev.user_data.st[0], sha256("uttarpradesh"));
  assert.equal(ev.user_data.zp[0], sha256("208001"));
  assert.equal(ev.user_data.country[0], sha256("in"));
  assert.equal(ev.user_data.external_id[0], sha256("user_123"));
  assert.equal(ev.user_data.fbp, "fb.1.1700000000.12345");
  assert.equal(ev.user_data.fbc, "fb.1.1700000000.AbCdEf");
  assert.equal(ev.user_data.client_ip_address, "203.0.113.10");
});

test("sendPurchaseConversionForOrder skips gracefully when unconfigured", async () => {
  delete process.env.META_PIXEL_ID;
  delete process.env.META_CAPI_ACCESS_TOKEN;

  const res = await sendPurchaseConversionForOrder({
    order: { _id: "1", orderNumber: "DR-1", totalAmount: 100, items: [] },
  });
  assert.deepEqual(res, { sent: false, reason: "not_configured" });
});

test("sendPurchaseConversionForOrder deduplicates across retries and concurrent claims", async () => {
  process.env.META_PIXEL_ID = "1709920297318752";
  process.env.META_CAPI_ACCESS_TOKEN = "dummy_token";
  delete process.env.META_TEST_EVENT_CODE;

  assert.equal(getMetaCapiConfig().apiVersion, "v27.0");

  const docState = {
    metaPurchaseClaimedAt: null,
    metaPurchaseSentAt: null,
    metaPurchaseEventId: "",
    metaPurchaseAttempts: 0,
    metaPurchaseLastError: "",
  };
  let fetchCalls = 0;

  const fakeOrderModel = {
    async updateOne(filter, update) {
      const canClaim =
        filter.metaPurchaseSentAt === null &&
        docState.metaPurchaseSentAt === null &&
        (docState.metaPurchaseClaimedAt === null ||
          docState.metaPurchaseClaimedAt <= filter.$or[2].metaPurchaseClaimedAt.$lte);

      if (filter.metaPurchaseSentAt === null) {
        if (!canClaim) return { matchedCount: 0 };
        Object.assign(docState, update.$set);
        docState.metaPurchaseAttempts += update.$inc?.metaPurchaseAttempts || 0;
        return { matchedCount: 1 };
      }

      if (update?.$set) {
        Object.assign(docState, update.$set);
      }
      return { matchedCount: 1 };
    },
  };

  const fakeFetch = async (url, init) => {
    fetchCalls += 1;
    assert.ok(url.includes("/v27.0/1709920297318752/events"));
    assert.equal(init.headers.Authorization, "Bearer dummy_token");
    const parsed = JSON.parse(init.body);
    assert.equal(parsed.test_event_code, undefined);
    if (fetchCalls === 1) {
      return {
        ok: false,
        status: 500,
        async json() {
          return { error: { message: "transient" } };
        },
      };
    }
    return {
      ok: true,
      status: 200,
      async json() {
        return { events_received: 1 };
      },
    };
  };

  const order = {
    _id: "ord_123",
    metaPurchaseEligibleAt: new Date(),
    orderStatus: "placed",
    paymentMethod: "razorpay",
    paymentStatus: "paid",
    orderNumber: "DR-999",
    totalAmount: 207,
    items: [{ product: "prod_1", price: 198, quantity: 1 }],
    customer: { email: "a@b.com", phone: "9876543210", name: "Test User" },
  };

  const first = await sendPurchaseConversionForOrder({
    order,
    OrderModel: fakeOrderModel,
    fetchImpl: fakeFetch,
  });
  assert.equal(first.sent, true);
  assert.equal(first.eventId, buildPurchaseEventId("DR-999"));
  assert.equal(fetchCalls, 2); // 1 transient 500 + 1 retry
  assert.ok(docState.metaPurchaseSentAt instanceof Date);
  assert.equal(docState.metaPurchaseClaimedAt, null);

  // Second call (e.g. webhook arriving after verify) must be deduplicated
  const second = await sendPurchaseConversionForOrder({
    order,
    OrderModel: fakeOrderModel,
    fetchImpl: fakeFetch,
  });
  assert.deepEqual(second, {
    sent: false,
    reason: "already_claimed",
    eventId: "purchase_DR-999",
  });
  assert.equal(fetchCalls, 2);

  delete process.env.META_PIXEL_ID;
  delete process.env.META_CAPI_ACCESS_TOKEN;
});

test("two-phase lease recovers from process crash and releases claim on permanent API failure", async () => {
  process.env.META_PIXEL_ID = "1709920297318752";
  process.env.META_CAPI_ACCESS_TOKEN = "EAAGsupersecrettoken123456";

  const staleTimestamp = new Date(Date.now() - CLAIM_LEASE_MS - 10000);
  const storedOrder = {
    _id: "ord_crash_1",
    metaPurchaseEligibleAt: new Date(),
    orderStatus: "placed",
    paymentMethod: "razorpay",
    paymentStatus: "paid",
    orderNumber: "DR-CRASH-1",
    totalAmount: 207,
    items: [{ product: "prod_1", price: 198, quantity: 1 }],
    customer: { email: "a@b.com", phone: "9876543210", name: "Crash Recovery" },
    metaPurchaseClaimedAt: staleTimestamp,
    metaPurchaseSentAt: null,
    metaPurchaseEventId: "purchase_DR-CRASH-1",
    metaPurchaseAttempts: 1,
    metaPurchaseLastError: "",
  };

  const fakeOrderModel = {
    async updateOne(filter, update) {
      if (filter.metaPurchaseSentAt === null) {
        const leaseExpired =
          storedOrder.metaPurchaseClaimedAt &&
          storedOrder.metaPurchaseClaimedAt <= filter.$or[2].metaPurchaseClaimedAt.$lte;
        if (
          storedOrder.metaPurchaseSentAt !== null ||
          (storedOrder.metaPurchaseClaimedAt && !leaseExpired)
        ) {
          return { matchedCount: 0 };
        }
        Object.assign(storedOrder, update.$set);
        storedOrder.metaPurchaseAttempts += update.$inc?.metaPurchaseAttempts || 0;
        return { matchedCount: 1 };
      }
      Object.assign(storedOrder, update.$set);
      return { matchedCount: 1 };
    },
    find() {
      const rows = [storedOrder];
      return {
        sort() { return this; },
        limit() { return Promise.resolve(rows); },
      };
    },
  };

  // Permanent 400 error releases claim and scrubs secret-looking tokens
  const badRes = await sendPurchaseConversionForOrder({
    order: storedOrder,
    OrderModel: fakeOrderModel,
    fetchImpl: async () => ({
      ok: false,
      status: 400,
      async json() {
        return { error: { message: "Invalid token EAAGsupersecrettoken123456" } };
      },
    }),
  });
  assert.equal(badRes.sent, false);
  assert.equal(storedOrder.metaPurchaseSentAt, null);
  assert.equal(storedOrder.metaPurchaseClaimedAt, null);
  assert.equal(storedOrder.metaPurchaseAttempts, 2);
  assert.ok(!storedOrder.metaPurchaseLastError.includes("EAAGsupersecret"));
  assert.ok(scrubErrorSummary("bad EAAG1234567890123").includes("[REDACTED]"));

  // Subsequent recovery sweep succeeds
  const sweep = await retryPendingMetaPurchases({
    OrderModel: fakeOrderModel,
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      async json() {
        return { events_received: 1 };
      },
    }),
  });
  assert.deepEqual(sweep, { checked: 1, sent: 1 });
  assert.ok(storedOrder.metaPurchaseSentAt instanceof Date);
  assert.equal(storedOrder.metaPurchaseLastError, "");

  delete process.env.META_PIXEL_ID;
  delete process.env.META_CAPI_ACCESS_TOKEN;
});

test("formatPublicCoupons exposes DEAL80 safely without leaking PII or inactive/used-up promos", () => {
  const now = new Date("2026-12-01T04:00:00Z");
  const list = formatPublicCoupons(
    [
      {
        _id: "c1",
        code: "DEAL80",
        discountType: "percentage",
        discountValue: 80,
        minimumOrder: 99,
        maximumDiscount: 500,
        paymentModes: ["cod", "prepaid"],
        active: true,
        assignedUserEmail: "",
        perUserUsage: [{ email: "other@example.com", count: 1 }],
      },
      {
        _id: "c2",
        code: "PRIVATEREF",
        discountType: "flat",
        discountValue: 100,
        active: true,
        assignedUserEmail: "friend@example.com",
      },
      {
        _id: "c3",
        code: "ONCEONLY",
        discountType: "percentage",
        discountValue: 10,
        maxUses: 1,
        active: true,
        perUserUsage: [{ email: "buyer@example.com", count: 1 }],
      },
      {
        _id: "c5",
        code: "ANU100",
        discountType: "percentage",
        discountValue: 100,
        active: true,
        minimumOrder: 0,
      },
      {
        _id: "c6",
        code: "COLLAB100",
        discountType: "flat",
        discountValue: 100,
        active: true,
        minimumOrder: 0,
      },
      {
        _id: "c4",
        code: "EXPIRED",
        active: true,
        expiryDate: new Date("2026-11-01T00:00:00Z"),
      },
    ],
    "buyer@example.com",
    now
  );

  assert.equal(list.length, 1);
  assert.equal(list[0].code, "DEAL80");
  // Active, unassigned storewide codes stay hidden too — only DEAL80 is public.
  assert.equal(list.some((c) => ["ANU100", "COLLAB100"].includes(c.code)), false);
  assert.deepEqual(list[0], {
    _id: "c1",
    code: "DEAL80",
    discountType: "percentage",
    discountValue: 80,
    minimumOrder: 99,
    maximumDiscount: 500,
    paymentModes: ["cod", "prepaid"],
  });
  assert.equal("perUserUsage" in list[0], false);
  assert.equal("assignedUserEmail" in list[0], false);
});

test("formatPublicCoupons exposes permanent SAVE5 while keeping CART5 recovery codes hidden", () => {
  const list = formatPublicCoupons([
    {
      _id: "s5",
      code: "SAVE5",
      discountType: "percentage",
      discountValue: 5,
      minimumOrder: 499,
      maximumDiscount: 150,
      paymentModes: ["prepaid"],
      expiryDate: null,
      active: true,
    },
    {
      _id: "rec1",
      code: "CART5-53614F",
      discountType: "percentage",
      discountValue: 5,
      minimumOrder: 499,
      maximumDiscount: 150,
      paymentModes: ["cod", "prepaid"],
      active: true,
    },
  ]);

  assert.equal(list.length, 1);
  assert.deepEqual(list[0], {
    _id: "s5",
    code: "SAVE5",
    discountType: "percentage",
    discountValue: 5,
    minimumOrder: 499,
    maximumDiscount: 150,
    paymentModes: ["prepaid"],
  });
});

test("ensureDefaultPublicCoupons seeds SAVE5 once and ignores existing or concurrent duplicates", async () => {
  const store = [];
  const CouponModel = {
    findOne: async ({ code }) => store.find((c) => c.code === code) || null,
    create: async (doc) => {
      store.push(doc);
      return doc;
    },
  };

  const firstRun = await ensureDefaultPublicCoupons(CouponModel);
  assert.equal(firstRun.length, DEFAULT_PUBLIC_COUPONS.length);
  assert.equal(store[0].code, "SAVE5");
  assert.equal(store[0].discountValue, 5);
  assert.equal(store[0].minimumOrder, 499);
  assert.equal(store[0].maximumDiscount, 150);
  assert.deepEqual(store[0].paymentModes, ["prepaid"]);
  assert.equal(store[0].expiryDate, null);

  const secondRun = await ensureDefaultPublicCoupons(CouponModel);
  assert.equal(secondRun.length, 0);
  assert.equal(store.length, 1);

  const racingModel = {
    findOne: async () => null,
    create: async () => {
      const err = new Error("duplicate");
      err.code = 11000;
      throw err;
    },
  };
  const raceRun = await ensureDefaultPublicCoupons(racingModel);
  assert.deepEqual(raceRun, []);
});

test("calculateAutoCashback applies 5% at ₹500+ and 0 below ₹500", () => {
  assert.equal(calculateAutoCashback(0), 0);
  assert.equal(calculateAutoCashback(499), 0);
  assert.equal(calculateAutoCashback(500), 25);
  assert.equal(calculateAutoCashback(510), 26);
});

test("sanitizeTrackingInput strips localhost IP and non-http URLs safely", () => {
  const clean = sanitizeTrackingInput(
    {
      fbp: "fb.1.1.1",
      eventSourceUrl: "javascript:alert(1)",
    },
    {
      headers: {
        "x-forwarded-for": "127.0.0.1",
        "user-agent": "TestAgent/1.0",
      },
    }
  );
  assert.equal(clean.fbp, "fb.1.1.1");
  assert.equal(clean.eventSourceUrl, undefined);
  assert.equal(clean.clientIpAddress, undefined);
  assert.equal(clean.clientUserAgent, "TestAgent/1.0");
  assert.equal(sha256Normalized("  "), null);
});


test("CAPI eligibility excludes historical and unconfirmed orders", () => {
  const order = { metaPurchaseEligibleAt: new Date(), orderStatus: "placed", paymentMethod: "razorpay", paymentStatus: "paid" };
  assert.equal(isEligibleMetaPurchaseOrder(order), true);
  assert.equal(isEligibleMetaPurchaseOrder({...order, metaPurchaseEligibleAt: null}), false);
  assert.equal(isEligibleMetaPurchaseOrder({...order, paymentStatus: "failed"}), false);
  assert.equal(isEligibleMetaPurchaseOrder({...order, orderStatus: "cancelled"}), false);
  assert.equal(isEligibleMetaPurchaseOrder({...order, orderStatus: "not_delivered"}), false);
  assert.equal(isEligibleMetaPurchaseOrder({...order, paymentMethod: "cod", paymentStatus: "pending", deliveryFee: 49}), false);
  assert.equal(isEligibleMetaPurchaseOrder({...order, paymentMethod: "cod", paymentStatus: "pending", deliveryFee: 0}), true);
  assert.equal(isEligibleMetaPurchaseOrder({...order, paymentMethod: "cod", paymentStatus: "partially_paid", deliveryFee: 49}), true);
});
