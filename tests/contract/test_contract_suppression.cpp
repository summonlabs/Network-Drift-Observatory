// Promises about how long a suppression lasts and what it counts for.
#include "contract/rig.hpp"

using namespace contract;

namespace {
const ndo::ActorId kOwner = ndo::ActorId::TryParse("owner").value();

ndo::ObservatoryPolicy Suppressing() {
  auto policy = SyntheticPolicy();
  ndo::SuppressionRule rule;
  rule.id = ndo::SuppressionId::TryParse("rule/1").value();
  rule.author = kOwner;
  rule.reason = "planned work";
  policy.suppressions.push_back(rule);
  return policy;
}
std::string StateOf(Rig& rig) { return ndo::ToText(rig.Only().state); }
}  // namespace

NDO_TEST(OperatorSuppressionOutlivesAResolution) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000)));
  rig.Evaluate();
  NDO_CHECK_STATUS(rig->SuppressFinding(rig.Only().id, kOwner, "known", std::nullopt, rig.clock));
  NDO_CHECK_STATUS(rig.Observe(Seen(2, 1500)));
  rig.Evaluate();
  NDO_CHECK_EQ(StateOf(rig), std::string("resolved"));
  NDO_CHECK_STATUS(rig.Observe(Seen(3, 9000)));
  rig.Evaluate();
  NDO_CHECK_EQ(StateOf(rig), std::string("suppressed"));
}

NDO_TEST(PolicySuppressionReachesFindingsThatExist) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000)));
  rig.Evaluate();
  NDO_CHECK_EQ(StateOf(rig), std::string("open"));
  NDO_CHECK_STATUS(rig->SetPolicy(Suppressing(), rig.clock));
  rig.Evaluate();
  NDO_CHECK_EQ(StateOf(rig), std::string("suppressed"));
  NDO_CHECK_STATUS(rig->SetPolicy(SyntheticPolicy(), rig.clock));
  rig.Evaluate();
  NDO_CHECK_EQ(StateOf(rig), std::string("open"));
}

NDO_TEST(SuppressionsOfThePolicyAreCounted) {
  Rig rig([](ndo::ObservatoryConfig& config) { config.policy = Suppressing(); });
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000)));
  rig.Evaluate();
  NDO_CHECK_EQ(rig->Stats().suppressions_active, std::size_t{1});
}
