// Promises about what a comparison may conclude.
#include "contract/rig.hpp"

using namespace contract;

namespace {
ndo::IntentGenerationDocument Forbidding() {
  auto intent = Intent();
  ndo::IntentObject forbidden;
  forbidden.id = Object("port/9");
  forbidden.existence = ndo::ObjectExistence::Forbidden;
  intent.objects.emplace(forbidden.id, forbidden);
  return intent;
}
}  // namespace

NDO_TEST(ForbiddenObjectNobodyLookedAtIsNotCompliance) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Forbidding()));
  auto snapshot = Seen(1, 1500);
  snapshot.unobserved.push_back(Object("port/9"));
  NDO_CHECK_STATUS(rig.Observe(snapshot));
  const auto evaluation = rig.Evaluate();
  NDO_CHECK(!evaluation.compliant);
  NDO_CHECK(!evaluation.compliance_decidable);
}

NDO_TEST(ForbiddenObjectNeedsASourceThatCanAssertAbsence) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Forbidding()));
  auto snapshot = Seen(1, 1500);
  snapshot.capabilities.asserts_absence = false;
  NDO_CHECK_STATUS(rig.Observe(snapshot));
  NDO_CHECK(!rig.Evaluate().compliant);
}

NDO_TEST(SourcesMayDisagreeAboutFieldsThatAreNotManaged) {
  Rig rig;
  auto intent = Intent();
  for (const auto& [name, kind] :
       {std::pair{"rx", ndo::FieldComparability::Unmanaged},
        std::pair{"tx", ndo::FieldComparability::ObserveOnly}}) {
    AddIntentObject(intent, "port/1", name, Number(0));
    intent.objects.at(Object("port/1")).fields.at(Path(name)).comparability = kind;
  }
  NDO_CHECK_STATUS(rig.Commit(intent));
  std::int64_t count = 0;
  for (const char* source : {"collector/a", "collector/b"}) {
    auto snapshot = Seen(1, 1500, "switch/1", source);
    AddObservedObject(snapshot, "port/1", "rx", Number(++count));
    AddObservedObject(snapshot, "port/1", "tx", Number(count));
    NDO_CHECK_STATUS(rig.Observe(snapshot));
  }
  NDO_CHECK(rig.Evaluate().compliant);
}

NDO_TEST(SourcesMayDisagreeAboutReservedMarkers) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  std::int64_t generation = 0;
  for (const char* source : {"collector/a", "collector/b"}) {
    auto snapshot = Seen(1, 1500, "switch/1", source);
    AddObservedObject(snapshot, "port/1", "@applied-generation", Number(++generation));
    NDO_CHECK_STATUS(rig.Observe(snapshot));
  }
  NDO_CHECK(rig.Evaluate().compliant);
}

NDO_TEST(PolicyClassesHoldForFieldsIntentDoesNotDeclare) {
  Rig rig([](ndo::ObservatoryConfig& config) {
    ndo::FieldClassRule rule;
    rule.selector.path_prefix = Path("counters");
    rule.comparability = ndo::FieldComparability::Unmanaged;
    config.policy.field_class_rules.push_back(rule);
  });
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  auto snapshot = Seen(1, 1500);
  AddObservedObject(snapshot, "port/1", "counters.rx", Number(7));
  NDO_CHECK_STATUS(rig.Observe(snapshot));
  NDO_CHECK(rig.Evaluate().compliant);
}

NDO_TEST(WrongValueUnderTheIntendedGenerationIsSimplyWrong) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Intent(4)));
  auto snapshot = Seen(1, 9000);
  AddObservedObject(snapshot, "port/1", "@applied-generation", Number(4));
  NDO_CHECK_STATUS(rig.Observe(snapshot));
  rig.Evaluate();
  NDO_CHECK_EQ(std::string(ndo::ToText(rig.Only().klass)), std::string("value-mismatch"));
}
