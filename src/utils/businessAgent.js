const mongoose = require("mongoose");
const fields = ["goods", "courier", "paymentFees", "otherCosts"];
const validAmount = n => typeof n === "number" && Number.isFinite(n) && n >= 0 && n <= 10000000 && Math.abs(n * 100 - Math.round(n * 100)) < 0.00001;
const rupees = n => Math.round(n * 100) / 100;
function validateCosts(value) {
  if (!value || !fields.every(k => validAmount(value[k]))) return null;
  return Object.fromEntries(fields.map(k => [k, value[k]]));
}
function calculateContribution(order, cost) {
  const validated = validateCosts(cost);
  if (!validated || !validAmount(order.totalAmount) || !validAmount(order.walletUsed ?? 0) || (order.walletUsed ?? 0) > order.totalAmount) return null;
  return rupees(order.totalAmount - (order.walletUsed ?? 0) - fields.reduce((n,k) => n + validated[k],0));
}
function makeTasks({ outOfStock, lowStock, paidCount, missingCostCount }) {
  const tasks = [];
  const add = (id, agent, title, detail) => tasks.push({ id, agent, title, detail, status: "open" });
  if (outOfStock > 0) add("stock-out","Inventory","Review sold-out products",outOfStock + " catalog products are out of stock; check promotions.");
  if (lowStock > 0) add("stock-low","Inventory","Review low stock",lowStock + " products have 1–3 units.");
  if (paidCount === 0) add("sales-check","Sales","Review checkout funnel","No qualifying paid order records in the last seven days; verify payments and funnel.");
  if (missingCostCount > 0) add("cost-check","Finance","Complete order costs",missingCostCount + " recent paid, delivered orders have no complete cost record.");
  return tasks;
}
const dayKey = date => new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Kolkata",year:"numeric",month:"2-digit",day:"2-digit"}).format(date);
function mountBusinessAgent({app, requireAdmin, Order, Product}) {
  const Run = mongoose.model("BusinessAgentRun", new mongoose.Schema({
    _id: String, at: Date, source: String,
    tasks: [{ _id: false, id: String, agent: String, title: String, detail: String, status: {type:String,enum:["open","done","dismissed"]}, resolvedAt: Date }]
  }, {versionKey:false}));
  const Control = mongoose.model("BusinessAgentControl", new mongoose.Schema({_id:String, paused:{type:Boolean,default:false}}, {versionKey:false}));
  const Cost = mongoose.model("BusinessOrderCost", new mongoose.Schema({_id:mongoose.Schema.Types.ObjectId,
    goods:Number,courier:Number,paymentFees:Number,otherCosts:Number,recordedAt:Date}, {versionKey:false}));
  const recent = now => ({createdAt:{$gte:new Date(+now-7*86400000),$lte:now}});
  const eligible = now => ({...recent(now), orderStatus:"delivered",paymentStatus:"paid"});
  async function scan(source) {
    const now = new Date();
    const key = dayKey(now);
    if ((await Control.findById("agent").lean())?.paused) return {skipped:"paused"};
    const previous = await Run.findById(key).lean();
    if (previous) return {skipped:"already_run",run:previous};
    const [outOfStock,lowStock,paidCount,missing] = await Promise.all([
      Product.countDocuments({stock:{$lte:0}}).maxTimeMS(10000),
      Product.countDocuments({stock:{$gt:0,$lte:3}}).maxTimeMS(10000),
      Order.countDocuments({...recent(now),paymentStatus:"paid",orderStatus:{$nin:["cancelled","returned","not_delivered"]}}).maxTimeMS(10000),
      Order.aggregate([{$match:eligible(now)},{$lookup:{from:Cost.collection.name,localField:"_id",foreignField:"_id",as:"cost"}},{$match:{cost:{$size:0}}},{$count:"count"}]).option({maxTimeMS:10000})
    ]);
    if ((await Control.findById("agent").lean())?.paused) return {skipped:"paused"};
    const tasks = makeTasks({outOfStock,lowStock,paidCount,missingCostCount:missing[0]?.count||0});
    try { await Run.updateOne({_id:key},{$setOnInsert:{at:now,source,tasks}},{upsert:true}); }
    catch(e){if(e.code!==11000)throw e;}
    return {run:await Run.findById(key).lean()};
  }
  const endpoint = handler => async(req,res) => {
    res.set("Cache-Control","no-store");
    try {await handler(req,res);}catch(e){console.error("Business agent request failed:",e.message);res.status(500).json({success:false,message:"Business agent data unavailable"});}
  };
  app.get("/api/admin/business-agent",requireAdmin,endpoint(async(req,res)=>{
    const [control,runs,orders,total] = await Promise.all([
      Control.findById("agent").lean(),Run.find().sort({at:-1}).limit(14).lean(),
      Order.find(eligible(new Date())).select("orderNumber createdAt totalAmount walletUsed").sort({createdAt:-1}).limit(25).lean(),
      Order.countDocuments(eligible(new Date())).maxTimeMS(10000)
    ]);
    const costs=await Cost.find({_id:{$in:orders.map(o=>o._id)}}).lean();
    const costMap=new Map(costs.map(c=>[String(c._id),c]));
    const rows=orders.map(o=>{const cost=validateCosts(costMap.get(String(o._id)));return {id:o._id,orderNumber:o.orderNumber,createdAt:o.createdAt,orderValue:o.totalAmount,walletUsed:o.walletUsed??0,cost,contribution:calculateContribution(o,cost)};});
    res.json({success:true,paused:!!control?.paused,runs,profit:{rows,totalEligible:total,covered:rows.filter(r=>r.contribution!==null).length,knownContribution:rupees(rows.reduce((n,r)=>n+(r.contribution??0),0))},externalWritesEnabled:false});
  }));
  app.post("/api/admin/business-agent/scan",requireAdmin,endpoint(async(req,res)=>res.json({success:true,...await scan("manual")})));
  app.put("/api/admin/business-agent/control",requireAdmin,endpoint(async(req,res)=>{
    if(typeof req.body?.paused!=="boolean")return res.status(400).json({success:false,message:"paused must be boolean"});
    await Control.updateOne({_id:"agent"},{$set:{paused:req.body.paused}},{upsert:true});
    res.json({success:true,paused:req.body.paused});
  }));
  app.put("/api/admin/business-agent/tasks/:day/:id",requireAdmin,endpoint(async(req,res)=>{
    const status=req.body?.status;
    if(!["done","dismissed"].includes(status)||!/^\d{4}-\d{2}-\d{2}$/.test(req.params.day)||!["stock-out","stock-low","sales-check","cost-check"].includes(req.params.id))return res.status(400).json({success:false,message:"Invalid task update"});
    const result=await Run.updateOne({_id:req.params.day,tasks:{$elemMatch:{id:req.params.id,status:"open"}}},{$set:{"tasks.$.status":status,"tasks.$.resolvedAt":new Date()}});
    if(!result.modifiedCount)return res.status(409).json({success:false,message:"Task not open or not found"});
    res.json({success:true});
  }));
  app.put("/api/admin/business-agent/costs/:id",requireAdmin,endpoint(async(req,res)=>{
    const cost=validateCosts(req.body);
    if(!mongoose.isValidObjectId(req.params.id)||!cost)return res.status(400).json({success:false,message:"Enter all four nonnegative actual cost amounts"});
    const order=await Order.exists({_id:req.params.id,...eligible(new Date())});
    if(!order)return res.status(404).json({success:false,message:"Eligible paid delivered order not found"});
    await Cost.updateOne({_id:order._id},{$set:{...cost,recordedAt:new Date()}},{upsert:true});
    res.json({success:true});
  }));
  let busy=false;
  const tick=async()=>{if(busy||mongoose.connection.readyState!==1)return;busy=true;try{await scan("scheduled");}catch(e){console.error("Business agent scan failed:",e.message);}finally{busy=false;}};
  return ()=>{setTimeout(tick,30000).unref();setInterval(tick,60*60*1000).unref();};
}
module.exports={mountBusinessAgent,validateCosts,calculateContribution,makeTasks,dayKey};
