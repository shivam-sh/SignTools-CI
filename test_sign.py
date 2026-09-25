import contextlib
import copy
import io
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import sign


class ProvisioningIdentityTests(unittest.TestCase):
    def prepare(self, profile_id, bundle_id="me.anishs.ios.yt"):
        signer = sign.Signer.__new__(sign.Signer)
        signer.opts = SimpleNamespace(
            team_id="57JZ8PNB2Z", prov_file=Path("profile"), force_original_id=False
        )
        signer.is_mac_app = False
        signer.old_main_bundle_id = signer.main_bundle_id = "me.anishs.ios.yt"
        signer.mappings = {}
        profile = {
            "application-identifier": profile_id,
            "com.apple.developer.default-data-protection": "NSFileProtectionComplete",
        }
        with (
            patch.object(sign, "get_info_plist_path", return_value=Path("Info.plist")),
            patch.object(sign, "plist_load", return_value={"CFBundleIdentifier": bundle_id}),
            patch.object(sign, "codesign_dump_entitlements", return_value={}),
            patch.object(sign, "dump_prov_entitlements", return_value=copy.deepcopy(profile)),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            return signer._Signer__prepare_primary(Path("YouTube.app"), Path("work"))

    def test_allowed_wildcards_and_explicit_identity(self):
        for profile_id in (
            "57JZ8PNB2Z.*",
            "57JZ8PNB2Z.me.anishs.*",
            "57JZ8PNB2Z.me.anishs.ios.yt",
        ):
            with self.subTest(profile_id=profile_id):
                result = self.prepare(profile_id)
                self.assertEqual(result.entitlements["application-identifier"], "57JZ8PNB2Z.me.anishs.ios.yt")
                self.assertEqual(result.entitlements["com.apple.developer.default-data-protection"], "NSFileProtectionComplete")

    def test_extension_identity(self):
        result = self.prepare("57JZ8PNB2Z.me.anishs.*", "me.anishs.ios.yt.extension")
        self.assertEqual(result.entitlements["application-identifier"], "57JZ8PNB2Z.me.anishs.ios.yt.extension")

    def test_out_of_scope_wildcards_rejected(self):
        for profile_id in ("57JZ8PNB2Z.other.*", "OTHERTEAM00.*", "57JZ8PNB2Z.me.anish.*", "57JZ8PNB2Z.me.anishs.ios.yt.*"):
            with self.subTest(profile_id=profile_id), self.assertRaisesRegex(ValueError, "does not permit"):
                self.prepare(profile_id)

    def test_explicit_mismatch_retains_existing_behavior(self):
        profile_id = "57JZ8PNB2Z.other.app"
        self.assertEqual(self.prepare(profile_id).entitlements["application-identifier"], profile_id)


if __name__ == "__main__":
    unittest.main()
