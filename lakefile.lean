import Lake
open Lake DSL

package projectAssemblyFormal where
  version := v!"0.1.0"

input_file ext4ValidatorBytes where
  path := "formal/ProjectAssembly/Ext4Validator.hex"

@[default_target]
lean_lib ProjectAssembly where
  srcDir := "formal"
  needs := #[ext4ValidatorBytes]
