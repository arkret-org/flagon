//! Current-v1 Directory capability regression: only public Realm reads are claimed.

use arkret_wire::{BindingKind, ServiceOperationId, operation_bundle_descriptor};

#[test]
fn public_read_bundle_matches_the_documented_directory_surface() {
    let bundle =
        operation_bundle_descriptor("ak.operation_bundle.directory_service.public_read.v1")
            .expect("generated public_read bundle");
    for operation in [
        ServiceOperationId::FindDirectoryReadDescribeV1,
        ServiceOperationId::FindDirectoryReadSearchRealmsV1,
        ServiceOperationId::FindDirectoryReadResolveRealmV1,
    ] {
        assert!(bundle.contains(operation, BindingKind::HttpJson));
    }
    assert_eq!(bundle.members.len(), 3);
}
