"""Run release-key filesystem regressions with the original native acceptance."""
import test_opposite_self as original_acceptance


class WeChatReleaseKeyBoundaryAcceptance(original_acceptance.OppositeSelfAcceptance):
    def test_release_key_boundary_and_release_regressions(self):
        self.node_tests(["apps/wechat-mini/release/upload.test.mjs"])
