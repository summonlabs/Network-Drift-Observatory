// Promises about policy documents.
#include "contract/rig.hpp"

using namespace contract;

NDO_TEST(MinimumSeverityBuildsOnBroaderRulesInAnyOrder) {
  auto policy = SyntheticPolicy();
  ndo::SeverityRule narrow;
  narrow.selector.target = Target("switch/1");
  narrow.min_severity = ndo::Severity::High;
  narrow.severity = ndo::Severity::Critical;
  ndo::SeverityRule broad;
  broad.severity = ndo::Severity::High;
  policy.severity_rules = {narrow, broad};
  const auto severity = policy.SeverityFor(Target("switch/1"), Object("port/1"), Path("mtu"),
                                           ndo::DriftClass::ValueMismatch);
  NDO_CHECK_EQ(std::string(ndo::ToText(severity)), std::string("critical"));
}

NDO_TEST(PolicyWithoutAnEvidenceClassIsRefusedAtRunTimeToo) {
  Rig rig;
  auto policy = SyntheticPolicy();
  policy.evidence = ndo::EvidenceClass::Unknown;
  NDO_CHECK(!rig->SetPolicy(policy, rig.clock).ok());
}

NDO_TEST(SuppressionReasonOfAPolicyIsText) {
  auto policy = SyntheticPolicy();
  ndo::SuppressionRule rule;
  rule.id = ndo::SuppressionId::TryParse("rule/1").value();
  rule.author = ndo::ActorId::TryParse("owner").value();
  rule.reason = "\xff\xfe";
  policy.suppressions.push_back(rule);
  NDO_CHECK(!policy.Validate(ndo::RuntimeLimits{}).ok());
}
