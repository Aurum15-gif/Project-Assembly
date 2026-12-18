import Lake
open Lake DSL

package projectAssemblyFormal where
  version := v!"0.1.0"

@[default_target]
lean_lib ProjectAssembly where
  srcDir := "formal"
