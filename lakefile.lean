import Lake
open Lake DSL

package projectAssemblyFormal where
  version := v!"0.1.0"

input_file ext4ValidatorBytes where
  path := "formal/ProjectAssembly/Ext4Validator.hex"

input_file bootPlannerEntryBytes where
  path := "formal/ProjectAssembly/BootPlannerEntry.hex"

input_file bootPlannerPreflightBytes where
  path := "formal/ProjectAssembly/BootPlannerPreflight.hex"

input_file bootPlannerOverlapRestBytes where
  path := "formal/ProjectAssembly/BootPlannerOverlapRest.hex"

input_file bootPlannerRawMapBytes where
  path := "formal/ProjectAssembly/BootPlannerRawMap.hex"

input_file bootPlannerRawOverlapBytes where
  path := "formal/ProjectAssembly/BootPlannerRawOverlap.hex"

input_file bootPlannerDescriptorArrayBytes where
  path := "formal/ProjectAssembly/BootPlannerDescriptorArray.hex"

input_file bootPlannerDescriptorOverlapBytes where
  path := "formal/ProjectAssembly/BootPlannerDescriptorOverlap.hex"

input_file bootPlannerPagingValidationBytes where
  path := "formal/ProjectAssembly/BootPlannerPagingValidation.hex"

input_file bootPlannerCacheImageBytes where
  path := "formal/ProjectAssembly/BootPlannerCacheImage.hex"

input_file bootPlannerOutputInitBytes where
  path := "formal/ProjectAssembly/BootPlannerOutputInit.hex"

input_file bootPlannerSectionCallsBytes where
  path := "formal/ProjectAssembly/BootPlannerSectionCalls.hex"

input_file bootPlannerBootInfoPageBytes where
  path := "formal/ProjectAssembly/BootPlannerBootInfoPage.hex"

input_file bootPlannerRawMapPageBytes where
  path := "formal/ProjectAssembly/BootPlannerRawMapPage.hex"

input_file bootPlannerApPageBytes where
  path := "formal/ProjectAssembly/BootPlannerApPage.hex"

input_file bootPlannerAcpiLoopBytes where
  path := "formal/ProjectAssembly/BootPlannerAcpiLoop.hex"

input_file bootPlannerFramebufferBytes where
  path := "formal/ProjectAssembly/BootPlannerFramebuffer.hex"

input_file bootPlannerSealBytes where
  path := "formal/ProjectAssembly/BootPlannerSeal.hex"

input_file bootPlannerReturnBytes where
  path := "formal/ProjectAssembly/BootPlannerReturn.hex"

input_file bootDescriptorPreflightBytes where
  path := "formal/ProjectAssembly/BootDescriptorPreflight.hex"

input_file bootDescriptorScanBytes where
  path := "formal/ProjectAssembly/BootDescriptorScan.hex"

input_file bootCacheWrapperBytes where
  path := "formal/ProjectAssembly/BootCacheWrapper.hex"

input_file bootCacheRangePreflightBytes where
  path := "formal/ProjectAssembly/BootCacheRangePreflight.hex"

input_file bootCacheCr0WidthBytes where
  path := "formal/ProjectAssembly/BootCacheCr0Width.hex"

input_file bootCachePatBytes where
  path := "formal/ProjectAssembly/BootCachePat.hex"

input_file bootCacheMtrrCapabilityBytes where
  path := "formal/ProjectAssembly/BootCacheMtrrCapability.hex"

input_file bootCacheArrayStorageBytes where
  path := "formal/ProjectAssembly/BootCacheArrayStorage.hex"

input_file bootCacheFixedScanBytes where
  path := "formal/ProjectAssembly/BootCacheFixedScan.hex"

input_file bootCacheVariableScanBytes where
  path := "formal/ProjectAssembly/BootCacheVariableScan.hex"

input_file bootCacheSegmentLoopBytes where
  path := "formal/ProjectAssembly/BootCacheSegmentLoop.hex"

input_file bootCacheRangeReturnBytes where
  path := "formal/ProjectAssembly/BootCacheRangeReturn.hex"

input_file bootCacheUcPreflightBytes where
  path := "formal/ProjectAssembly/BootCacheUcPreflight.hex"

input_file bootCacheUcEndpointsBytes where
  path := "formal/ProjectAssembly/BootCacheUcEndpoints.hex"

input_file bootCacheUcPatReturnBytes where
  path := "formal/ProjectAssembly/BootCacheUcPatReturn.hex"

input_file bootCacheSegmentEntryBytes where
  path := "formal/ProjectAssembly/BootCacheSegmentEntry.hex"

input_file bootCacheFixedSelectionBytes where
  path := "formal/ProjectAssembly/BootCacheFixedSelection.hex"

input_file bootCacheVariableSelectionBytes where
  path := "formal/ProjectAssembly/BootCacheVariableSelection.hex"

input_file bootCacheOverlapResolveBytes where
  path := "formal/ProjectAssembly/BootCacheOverlapResolve.hex"

input_file bootCacheBoundaryUpdateBytes where
  path := "formal/ProjectAssembly/BootCacheBoundaryUpdate.hex"

input_file bootCacheSegmentReturnBytes where
  path := "formal/ProjectAssembly/BootCacheSegmentReturn.hex"

input_file bootCacheCaptureExtentsBytes where
  path := "formal/ProjectAssembly/BootCacheCaptureExtents.hex"

input_file bootCacheCaptureCpuPagingBytes where
  path := "formal/ProjectAssembly/BootCacheCaptureCpuPaging.hex"

input_file bootCacheCaptureCr0InitBytes where
  path := "formal/ProjectAssembly/BootCacheCaptureCr0Init.hex"

input_file bootCacheCaptureVariableReadBytes where
  path := "formal/ProjectAssembly/BootCacheCaptureVariableRead.hex"

input_file bootCacheCaptureVariableNormalizeBytes where
  path := "formal/ProjectAssembly/BootCacheCaptureVariableNormalize.hex"

input_file elfStackAtBaseBytes where
  path := "formal/ProjectAssembly/ElfStackAtBase.hex"

input_file elfInterpreterPathCopyBytes where
  path := "formal/ProjectAssembly/ElfInterpreterPathCopy.hex"

input_file elfRelativeRelocationStoreBytes where
  path := "formal/ProjectAssembly/ElfRelativeRelocationStore.hex"

input_file elfRelativeRelocationCompareBytes where
  path := "formal/ProjectAssembly/ElfRelativeRelocationCompare.hex"

input_file elfBackingReservedBytes where
  path := "formal/ProjectAssembly/ElfBackingReserved.hex"

input_file elfBackingFailureBytes where
  path := "formal/ProjectAssembly/ElfBackingFailure.hex"

input_file pagingCanonicalBytes where
  path := "formal/ProjectAssembly/PagingCanonical.hex"

input_file rangesDisjointBytes where
  path := "formal/ProjectAssembly/RangesDisjoint.hex"

input_file bucketDeltaBytes where
  path := "formal/ProjectAssembly/BucketDelta.hex"

input_file apCanonicalBytes where
  path := "formal/ProjectAssembly/ApCanonical.hex"

input_file pageAccessCanonicalBytes where
  path := "formal/ProjectAssembly/PageAccessCanonical.hex"

input_file ext4ReadUsesDiskBytes where
  path := "formal/ProjectAssembly/Ext4ReadUsesDisk.hex"

input_file tailWrappersBytes where
  path := "formal/ProjectAssembly/TailWrappers.hex"

input_file checksumBytes where
  path := "formal/ProjectAssembly/Checksum.hex"

input_file processRootReleaseBytes where
  path := "formal/ProjectAssembly/ProcessRootRelease.hex"

@[default_target]
lean_lib ProjectAssembly where
  srcDir := "formal"
  needs := #[ext4ValidatorBytes, bootPlannerEntryBytes, bootPlannerPreflightBytes, bootPlannerOverlapRestBytes, bootPlannerRawMapBytes, bootPlannerRawOverlapBytes, bootPlannerDescriptorArrayBytes, bootPlannerDescriptorOverlapBytes, bootPlannerPagingValidationBytes, bootPlannerCacheImageBytes, bootPlannerOutputInitBytes, bootPlannerSectionCallsBytes, bootPlannerBootInfoPageBytes, bootPlannerRawMapPageBytes, bootPlannerApPageBytes, bootPlannerAcpiLoopBytes, bootPlannerFramebufferBytes, bootPlannerSealBytes, bootPlannerReturnBytes, bootDescriptorPreflightBytes, bootDescriptorScanBytes, bootCacheWrapperBytes, bootCacheRangePreflightBytes, bootCacheCr0WidthBytes, bootCachePatBytes, bootCacheMtrrCapabilityBytes, bootCacheArrayStorageBytes, bootCacheFixedScanBytes, bootCacheVariableScanBytes, bootCacheSegmentLoopBytes, bootCacheRangeReturnBytes, bootCacheUcPreflightBytes, bootCacheUcEndpointsBytes, bootCacheUcPatReturnBytes, bootCacheSegmentEntryBytes, bootCacheFixedSelectionBytes, bootCacheVariableSelectionBytes, bootCacheOverlapResolveBytes, bootCacheBoundaryUpdateBytes, bootCacheSegmentReturnBytes, bootCacheCaptureExtentsBytes, bootCacheCaptureCpuPagingBytes, bootCacheCaptureCr0InitBytes, bootCacheCaptureVariableReadBytes, bootCacheCaptureVariableNormalizeBytes, elfStackAtBaseBytes, elfRelativeRelocationStoreBytes, elfRelativeRelocationCompareBytes, elfBackingReservedBytes, elfBackingFailureBytes, pagingCanonicalBytes, rangesDisjointBytes, bucketDeltaBytes, apCanonicalBytes, pageAccessCanonicalBytes, ext4ReadUsesDiskBytes, tailWrappersBytes, checksumBytes, processRootReleaseBytes]
