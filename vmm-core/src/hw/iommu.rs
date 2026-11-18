// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! `#![no_std]` virtual IOMMU domain manager (`CoreIommu`) built on [`VmmHostCore`].
//!
//! Coordinates hardware IOMMU domains across passthrough PCI endpoints while keeping all host
//! physical addresses (`HPA`) strictly outside `vmm-core`:
//! - **Identity / Bypass (`IOMMU_DOM_STAGE2_SHARED`)**: Lazily creates and shares a single
//!   `IOVA == GPA` domain backed by (or mirroring) the VM's `SHM_EXPORT` Guest RAM slots.
//! - **Per-Guest-Domain Paging (`IOMMU_DOM_PAGING`)**: Creates isolated hardware IOMMU domains
//!   as the guest attaches endpoints via `virtio-iommu` (or architectural vIOMMU), forwarding
//!   `(iova, size, gpa, prot)` mappings and rebinding endpoints via `pci_set_iommu_domain`.
//! - **2-Stage Nested Stage-1 (`IOMMU_DOM_NESTED_STAGE1`)**: Binds guest-owned Stage-1 page tables
//!   (`iommu_bind_stage1`) and forwards guest IOTLB invalidations (`iommu_invalidate`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::fmt::{self, Debug, Formatter};

use crate::host::abi::IOMMU_DOM_NONE;
use crate::host::{
    HvError, HvResult, IommuDomainFlags, IommuDomainId, IommuInvalidation, IommuProt,
    IommuStage1Config, PciDevId, VmmHostCore,
};
use crate::sync::Mutex;

#[derive(Debug, Clone, Copy)]
struct GuestDomainRecord {
    hw_dom: IommuDomainId,
    flags: IommuDomainFlags,
}

#[derive(Debug, Clone, Copy)]
struct PassthroughEndpointRecord {
    dev_id: PciDevId,
    guest_dom: Option<u32>,
    hw_dom: IommuDomainId,
}

#[derive(Debug, Default)]
struct CoreIommuState {
    shared_stage2_dom: Option<IommuDomainId>,
    guest_domains: BTreeMap<u32, GuestDomainRecord>,
    endpoints: BTreeMap<u16, PassthroughEndpointRecord>,
}

pub struct CoreIommu {
    hv: Arc<dyn VmmHostCore>,
    state: Mutex<CoreIommuState>,
}

impl Debug for CoreIommu {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreIommu")
            .field("state", &self.state)
            .finish()
    }
}

impl CoreIommu {
    pub fn new(hv: Arc<dyn VmmHostCore>) -> Self {
        Self {
            hv,
            state: Mutex::new(CoreIommuState::default()),
        }
    }

    /// Obtain or lazily create the VM's default `IOMMU_DOM_STAGE2_SHARED` identity domain.
    ///
    /// If the underlying host does not expose explicit IOMMU domains (`HvError::Unsupported`),
    /// returns `IOMMU_DOM_NONE` so host backends that manage VFIO containers internally can still
    /// attach endpoints cleanly.
    pub fn ensure_shared_stage2_domain(&self) -> HvResult<IommuDomainId> {
        let mut st = self.state.lock();
        if let Some(dom) = st.shared_stage2_dom {
            return Ok(dom);
        }
        match self.hv.iommu_domain_create(IommuDomainFlags::STAGE2_SHARED) {
            Ok(dom) => {
                st.shared_stage2_dom = Some(dom);
                Ok(dom)
            }
            Err(HvError::Unsupported) => Ok(IOMMU_DOM_NONE),
            Err(e) => Err(e),
        }
    }

    /// Record a passthrough PCI endpoint (`guest_bdf -> PciDevId`) after `pci_attach`.
    pub fn register_endpoint(&self, guest_bdf: u16, dev_id: PciDevId, initial_dom: IommuDomainId) {
        let mut st = self.state.lock();
        st.endpoints.insert(
            guest_bdf,
            PassthroughEndpointRecord {
                dev_id,
                guest_dom: None,
                hw_dom: initial_dom,
            },
        );
    }

    /// Create or look up a guest IOMMU domain (`PAGING` or `NESTED_STAGE1`).
    pub fn ensure_guest_domain(
        &self,
        guest_dom_id: u32,
        flags: IommuDomainFlags,
    ) -> HvResult<IommuDomainId> {
        let mut st = self.state.lock();
        if let Some(rec) = st.guest_domains.get(&guest_dom_id) {
            if rec.flags != flags {
                return Err(HvError::InvalidParam);
            }
            return Ok(rec.hw_dom);
        }
        let hw_dom = self.hv.iommu_domain_create(flags)?;
        st.guest_domains
            .insert(guest_dom_id, GuestDomainRecord { hw_dom, flags });
        Ok(hw_dom)
    }

    /// Attach `guest_bdf` to isolated guest paging/nested domain `guest_dom_id`.
    pub fn attach_endpoint(
        &self,
        guest_dom_id: u32,
        guest_bdf: u16,
        flags: IommuDomainFlags,
    ) -> HvResult<()> {
        let hw_dom = self.ensure_guest_domain(guest_dom_id, flags)?;
        let mut st = self.state.lock();
        let Some(ep) = st.endpoints.get_mut(&guest_bdf) else {
            return Ok(());
        };
        if ep.hw_dom != hw_dom {
            self.hv.pci_set_iommu_domain(ep.dev_id, hw_dom)?;
            ep.hw_dom = hw_dom;
        }
        ep.guest_dom = Some(guest_dom_id);
        Ok(())
    }

    /// Detach `guest_bdf` from its isolated guest domain, returning it to the shared Stage-2
    /// domain (when present) and freeing the guest domain if no endpoints remain attached.
    pub fn detach_endpoint(&self, guest_bdf: u16) -> HvResult<()> {
        let shared_dom = self.ensure_shared_stage2_domain()?;
        let mut st = self.state.lock();
        let prev_guest_dom = {
            let Some(ep) = st.endpoints.get_mut(&guest_bdf) else {
                return Ok(());
            };
            if shared_dom != IOMMU_DOM_NONE && ep.hw_dom != shared_dom {
                self.hv.pci_set_iommu_domain(ep.dev_id, shared_dom)?;
                ep.hw_dom = shared_dom;
            }
            ep.guest_dom.take()
        };
        if let Some(gdom) = prev_guest_dom {
            let still_used = st.endpoints.values().any(|e| e.guest_dom == Some(gdom));
            if !still_used && let Some(rec) = st.guest_domains.remove(&gdom) {
                let _ = self.hv.iommu_domain_free(rec.hw_dom);
            }
        }
        Ok(())
    }

    /// Map `[iova .. iova + size)` -> `[gpa .. gpa + size)` inside `guest_dom_id`.
    pub fn map(
        &self,
        guest_dom_id: u32,
        iova: u64,
        size: u64,
        gpa: u64,
        prot: IommuProt,
    ) -> HvResult<()> {
        let hw_dom = self.ensure_guest_domain(guest_dom_id, IommuDomainFlags::PAGING)?;
        self.hv.iommu_map(hw_dom, iova, size, gpa, prot)
    }

    /// Unmap `[iova .. iova + size)` inside `guest_dom_id`.
    pub fn unmap(&self, guest_dom_id: u32, iova: u64, size: u64) -> HvResult<()> {
        let hw_dom = {
            let st = self.state.lock();
            st.guest_domains
                .get(&guest_dom_id)
                .map(|r| r.hw_dom)
                .ok_or(HvError::InvalidParam)?
        };
        self.hv.iommu_unmap(hw_dom, iova, size)
    }

    /// Bind a guest Stage-1 page-table / PASID directory to a `NESTED_STAGE1` domain.
    pub fn bind_stage1(&self, guest_dom_id: u32, cfg: &IommuStage1Config) -> HvResult<()> {
        let hw_dom = self.ensure_guest_domain(guest_dom_id, IommuDomainFlags::NESTED_STAGE1)?;
        self.hv.iommu_bind_stage1(hw_dom, cfg)
    }

    /// Forward a guest IOTLB / ATC invalidation to a `NESTED_STAGE1` domain.
    pub fn invalidate(&self, guest_dom_id: u32, req: &IommuInvalidation) -> HvResult<()> {
        let hw_dom = {
            let st = self.state.lock();
            st.guest_domains
                .get(&guest_dom_id)
                .map(|r| r.hw_dom)
                .ok_or(HvError::InvalidParam)?
        };
        self.hv.iommu_invalidate(hw_dom, req)
    }

    /// Rebind all passthrough endpoints back to the shared Stage-2 domain and tear down all
    /// guest-created paging/nested IOMMU domains on VM reset.
    pub fn reset(&self) {
        let mut st = self.state.lock();
        let shared = st.shared_stage2_dom;
        for ep in st.endpoints.values_mut() {
            ep.guest_dom = None;
            if let Some(sdom) = shared
                && ep.hw_dom != sdom
            {
                let _ = self.hv.pci_set_iommu_domain(ep.dev_id, sdom);
                ep.hw_dom = sdom;
            }
        }
        for rec in core::mem::take(&mut st.guest_domains).into_values() {
            let _ = self.hv.iommu_domain_free(rec.hw_dom);
        }
    }
}

impl Drop for CoreIommu {
    fn drop(&mut self) {
        let mut st = self.state.lock();
        for rec in core::mem::take(&mut st.guest_domains).into_values() {
            let _ = self.hv.iommu_domain_free(rec.hw_dom);
        }
        if let Some(sdom) = st.shared_stage2_dom.take() {
            let _ = self.hv.iommu_domain_free(sdom);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::abi::{IOMMU_INV_IOVA_RANGE, IOMMU_S1_FMT_ARM_SMMUV3};
    use crate::host::test::FakeHost;

    #[test]
    fn test_core_iommu_paging_nested_and_reset() {
        let host = Arc::new(FakeHost::default());
        let iommu = CoreIommu::new(host.clone());

        let shared = iommu.ensure_shared_stage2_domain().unwrap();
        assert_eq!(iommu.ensure_shared_stage2_domain().unwrap(), shared);

        let dev_id = host.pci_attach(0x0018, shared).unwrap();
        iommu.register_endpoint(0x0010, dev_id, shared);

        // Attach endpoint to guest paging domain 7, map IOVA -> GPA, then unmap.
        iommu
            .attach_endpoint(7, 0x0010, IommuDomainFlags::PAGING)
            .unwrap();
        iommu
            .map(7, 0xffff_8000_0000, 0x2000, 0x0100_0000, IommuProt::RW)
            .unwrap();
        iommu.unmap(7, 0xffff_8000_0000, 0x2000).unwrap();

        // Detach returns endpoint to `shared` and frees guest domain 7.
        iommu.detach_endpoint(0x0010).unwrap();
        assert_eq!(
            iommu.unmap(7, 0xffff_8000_0000, 0x1000),
            Err(HvError::InvalidParam)
        );

        // 2-stage nested Stage-1 bind + IOTLB invalidation on domain 9.
        iommu
            .bind_stage1(
                9,
                &IommuStage1Config {
                    format: IOMMU_S1_FMT_ARM_SMMUV3,
                    pasid_bits: 0,
                    flags: 0,
                    _pad: 0,
                    table_gpa: 0x4020_0000,
                    table_entries_log2: 4,
                    _reserved: 0,
                },
            )
            .unwrap();
        iommu
            .invalidate(
                9,
                &IommuInvalidation {
                    scope: IOMMU_INV_IOVA_RANGE,
                    pasid: 0,
                    iova: 0x1000_0000,
                    size: 0x1000,
                    granule: 0x1000,
                },
            )
            .unwrap();

        iommu.reset();
        assert_eq!(
            iommu.invalidate(9, &IommuInvalidation::default()),
            Err(HvError::InvalidParam)
        );
    }
}
