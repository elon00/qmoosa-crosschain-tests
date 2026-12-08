import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_crosschain_testsSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_crosschain_testsMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
