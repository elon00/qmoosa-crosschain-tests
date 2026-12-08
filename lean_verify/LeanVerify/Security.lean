import LeanVerify.Invariants
namespace LeanVerify
theorem qmoosa_crosschain_tests_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : qmoosa_crosschain_testsMint st amt val = none := by
  simp [qmoosa_crosschain_testsMint, hLock]

theorem qmoosa_crosschain_tests_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * qmoosa_crosschain_testsUnitCostWei) : qmoosa_crosschain_testsMint st amt val = none := by
  unfold qmoosa_crosschain_testsMint
  simp [Nat.not_le_of_lt hUnder]

theorem qmoosa_crosschain_tests_zero_owner_rejected (st : ContractState) :
    qmoosa_crosschain_testsAcceptOwner st 0 = none := by
  simp [qmoosa_crosschain_testsAcceptOwner]
end LeanVerify
