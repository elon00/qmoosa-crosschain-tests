-- Grounded in qmoosa-crosschain-tests (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_crosschain_testsUnitCostWei : Nat := 100000
def qmoosa_crosschain_testsMaxCap : Nat := 10000
def qmoosa_crosschain_testsDecimals : Nat := 18
inductive QmoosaCrosschainTestsErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
