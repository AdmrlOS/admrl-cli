package compose

import "fmt"

// Storage hooks. This module has no database dependency: the backend's BSON
// codec for ConfigurationSpec (configuration_versions.spec) is built from the
// helpers below and MigrateSpecV1, so the stored bytes are decided here.
//
// Rows written before spec.version 2 have no "version" key: they decode as
// SpecV1 and are migrated in memory (MigrateSpecV1, lazy migration on read;
// the migration keeps any version-1 residue). New rows are written in
// version 2, except a spec that carries version-1 residue (exotic host
// namespaces that only a version-1 row can hold): that one is written in its
// version-1 form so the device keeps receiving exactly the same workload.

// LegacyForStorage returns the version-1 form a spec must be stored in: nil
// (store version 2) unless the spec carries version-1 residue. A residue spec
// that version 1 cannot express is an error (nothing may be stored).
func LegacyForStorage(s *ConfigurationSpec) (*SpecV1, error) {
	if !s.HasLegacyResidue() {
		return nil, nil
	}
	v1, blockers := legacyFromV2(s)
	if v1 == nil {
		return nil, fmt.Errorf("configuration spec: version-1 residue on a set version 1 cannot express: %v", blockers)
	}
	return v1, nil
}
