import pytest
import fullstack.cdncache as mod

CASES = [
    ("cdc_key_canonical", (1,)),
    ("cdc_version_param", (1,)),
    ("cdc_expire_refresh", (1,)),
    ("cdc_exif_orient", (1,)),
    ("cdc_equivalence_merge", (1,)),
    ("cdc_prefix_purge", (1,)),
    ("load_cdncache", (1,)),
    ("build_cdncache", (1,)),
    ("render_cdncache", (1,)),
    ("validate_cdncache", (1,)),
    ("metrics_cdncache", (1,)),
    ("audit_cdncache", (1,)),
    ("fallback_cdncache", (1,)),
    ("determinism_cdncache", (1,)),
    ("replay_cdncache", (1,)),
]

@pytest.mark.parametrize("fn_name,args", CASES)
def test_contract(fn_name, args):
    fn = getattr(mod, fn_name)
    assert fn(*args) is not None
