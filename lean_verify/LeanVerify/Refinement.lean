import LeanVerify.Correctness
namespace LeanVerify
def qmoosa_crosschain_testsInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (qmoosa_crosschain_testsMint qmoosa_crosschain_testsInit 2 (2 * qmoosa_crosschain_testsUnitCostWei)).isSome = true := by decide
example : qmoosa_crosschain_testsMint { qmoosa_crosschain_testsInit with locked := 2 } 1 qmoosa_crosschain_testsUnitCostWei = none := by decide
example : qmoosa_crosschain_testsAcceptOwner qmoosa_crosschain_testsInit 0 = none := by decide
end LeanVerify
