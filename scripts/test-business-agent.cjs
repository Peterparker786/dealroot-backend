const test=require("node:test");const assert=require("node:assert/strict");const {validateCosts,calculateContribution,makeTasks,dayKey}=require("../src/utils/businessAgent");
const costs={goods:100,courier:75,paymentFees:5,otherCosts:10};
test("contribution subtracts wallet and all supplied costs",()=>assert.equal(calculateContribution({totalAmount:300,walletUsed:20},costs),90));
test("missing costs, invalid amounts and inconsistent wallet never produce a profit number",()=>{assert.equal(calculateContribution({totalAmount:300},null),null);assert.equal(validateCosts({...costs,goods:-1}),null);assert.equal(validateCosts({...costs,goods:"100"}),null);assert.equal(calculateContribution({totalAmount:300,walletUsed:301},costs),null);});
test("explicit zero costs valid; loss retained",()=>{assert.equal(validateCosts({goods:0,courier:0,paymentFees:0,otherCosts:0}).goods,0);assert.equal(calculateContribution({totalAmount:100},costs),-90);});
test("only actionable deterministic tasks",()=>{assert.equal(makeTasks({outOfStock:0,lowStock:0,paidCount:1,missingCostCount:0}).length,0);assert.deepEqual(makeTasks({outOfStock:1,lowStock:1,paidCount:0,missingCostCount:1}).map(x=>x.id),["stock-out","stock-low","sales-check","cost-check"]);});
test("daily key uses IST",()=>assert.equal(dayKey(new Date("2026-12-01T19:00:00Z")),"2026-12-02"));
