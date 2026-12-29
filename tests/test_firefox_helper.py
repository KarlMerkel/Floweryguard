"""Кроссплатформенные тесты автоматической политики прокси для Firefox (policies.json)."""
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from flowguard.config import Config
from flowguard.firefox_helper import (
    FirefoxPolicyManager,
    build_proxy_policy,
    inspect_firefox_profiles,
)


class TestFirefoxHelper(unittest.TestCase):
    def test_create_and_restore_new_policies_json_and_dir(self):
        with tempfile.TemporaryDirectory() as td:
            backup_dir = os.path.join(td, "flowery")
            os.makedirs(backup_dir)
            dist_dir = os.path.join(td, "firefox", "distribution")
            policy_path = os.path.join(dist_dir, "policies.json")

            mgr = FirefoxPolicyManager(backup_dir=backup_dir, policy_paths=[policy_path])
            res = mgr.enable(mode="system", check_running=False)
            self.assertTrue(res["applied"])
            self.assertTrue(res["changed"])
            self.assertTrue(mgr.is_active)
            self.assertTrue(os.path.isfile(policy_path))
            self.assertTrue(os.path.isfile(mgr.backup_path))

            raw = open(policy_path, "rb").read()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            data = json.loads(raw.decode("utf-8"))
            self.assertEqual(data, {"policies": {"Proxy": {"Mode": "system", "Locked": True}}})

            # Повторный вызов не меняет файл и не перезаписывает бэкап.
            res2 = mgr.enable(mode="system", check_running=False)
            self.assertTrue(res2["applied"])
            self.assertFalse(res2["changed"])

            self.assertTrue(mgr.disable())
            self.assertFalse(mgr.is_active)
            self.assertFalse(os.path.exists(policy_path))
            self.assertFalse(os.path.exists(dist_dir))
            self.assertFalse(os.path.exists(mgr.backup_path))

    def test_merge_and_restore_existing_policies_without_losing_other_keys(self):
        with tempfile.TemporaryDirectory() as td:
            backup_dir = os.path.join(td, "flowery")
            os.makedirs(backup_dir)
            dist_dir = os.path.join(td, "firefox", "distribution")
            os.makedirs(dist_dir)
            policy_path = os.path.join(dist_dir, "policies.json")
            original = json.dumps({"policies": {"DisableTelemetry": True}}, indent=2) + "\n"
            with open(policy_path, "w", encoding="utf-8") as f:
                f.write(original)

            mgr = FirefoxPolicyManager(backup_dir=backup_dir, policy_paths=[policy_path])
            res = mgr.enable(mode="system", disable_ech=True, check_running=False)
            self.assertTrue(res["applied"])
            merged = json.loads(open(policy_path, "r", encoding="utf-8").read())
            self.assertTrue(merged["policies"]["DisableTelemetry"])
            self.assertEqual(merged["policies"]["Proxy"], {"Mode": "system", "Locked": True})
            self.assertTrue(merged["policies"]["DisableEncryptedClientHello"])

            self.assertTrue(mgr.disable())
            self.assertEqual(open(policy_path, "r", encoding="utf-8").read(), original)
            self.assertTrue(os.path.isdir(dist_dir))

    def test_refuses_to_overwrite_existing_corporate_proxy_or_invalid_json(self):
        with tempfile.TemporaryDirectory() as td:
            backup_dir = os.path.join(td, "flowery")
            os.makedirs(backup_dir)
            corp_path = os.path.join(td, "corp", "policies.json")
            os.makedirs(os.path.dirname(corp_path))
            corp_original = json.dumps(
                {"policies": {"Proxy": {"Mode": "manual", "HTTPProxy": "corp:3128"}}}, indent=2
            )
            with open(corp_path, "w", encoding="utf-8") as f:
                f.write(corp_original)

            mgr_corp = FirefoxPolicyManager(backup_dir=backup_dir, policy_paths=[corp_path])
            res_corp = mgr_corp.enable(mode="system", check_running=False)
            self.assertFalse(res_corp["applied"])
            self.assertTrue(res_corp["warnings"])
            self.assertEqual(open(corp_path, "r", encoding="utf-8").read(), corp_original)

            bad_path = os.path.join(td, "bad", "policies.json")
            os.makedirs(os.path.dirname(bad_path))
            with open(bad_path, "w", encoding="utf-8") as f:
                f.write("{invalid json")

            mgr_bad = FirefoxPolicyManager(backup_dir=backup_dir, policy_paths=[bad_path])
            res_bad = mgr_bad.enable(mode="system", check_running=False)
            self.assertFalse(res_bad["applied"])
            self.assertTrue(res_bad["warnings"])
            self.assertEqual(open(bad_path, "r", encoding="utf-8").read(), "{invalid json")

    def test_external_edit_during_run_preserves_new_external_policy_on_disable(self):
        with tempfile.TemporaryDirectory() as td:
            backup_dir = os.path.join(td, "flowery")
            os.makedirs(backup_dir)
            policy_path = os.path.join(td, "firefox", "distribution", "policies.json")

            mgr = FirefoxPolicyManager(backup_dir=backup_dir, policy_paths=[policy_path])
            mgr.enable(mode="system", check_running=False)

            data = json.loads(open(policy_path, "r", encoding="utf-8").read())
            data["policies"]["DisablePocket"] = True
            with open(policy_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

            self.assertTrue(mgr.disable())
            after = json.loads(open(policy_path, "r", encoding="utf-8").read())
            self.assertEqual(after, {"policies": {"DisablePocket": True}})

    def test_manual_mode_policy_and_force_cleanup_without_backup(self):
        with tempfile.TemporaryDirectory() as td:
            backup_dir = os.path.join(td, "flowery")
            os.makedirs(backup_dir)
            policy_path = os.path.join(td, "firefox", "distribution", "policies.json")

            manual = build_proxy_policy(mode="manual", proxy_host="127.0.0.1", proxy_port=8118)
            self.assertEqual(manual["Mode"], "manual")
            self.assertEqual(manual["HTTPProxy"], "127.0.0.1:8118")
            self.assertEqual(manual["SSLProxy"], "127.0.0.1:8118")
            self.assertTrue(manual["UseHTTPProxyForHTTPS"])
            self.assertTrue(manual["Locked"])

            mgr = FirefoxPolicyManager(backup_dir=backup_dir, policy_paths=[policy_path])
            mgr.enable(mode="manual", proxy_host="127.0.0.1", proxy_port=8118, check_running=False)
            # Имитируем потерю файла бэкапа после жёсткого завершения: force_cleanup всё равно убирает наш шаблон.
            os.remove(mgr.backup_path)
            mgr.force_cleanup()
            self.assertFalse(os.path.exists(policy_path))

    def test_running_firefox_hint_flag_and_config_defaults(self):
        with tempfile.TemporaryDirectory() as td:
            backup_dir = os.path.join(td, "flowery")
            os.makedirs(backup_dir)
            policy_path = os.path.join(td, "firefox", "distribution", "policies.json")

            mgr = FirefoxPolicyManager(backup_dir=backup_dir, policy_paths=[policy_path])
            with patch("flowguard.firefox_helper.is_firefox_running", return_value=True):
                res = mgr.enable(mode="system", check_running=True)
            self.assertTrue(res["changed"])
            self.assertTrue(res["firefox_running"])

            with patch("flowguard.firefox_helper.is_firefox_running", return_value=True):
                res2 = mgr.enable(mode="system", check_running=True)
            self.assertFalse(res2["changed"])
            self.assertFalse(res2["firefox_running"])

            cfg = Config(config_path=os.path.join(td, "missing.ini"))
            self.assertTrue(cfg.auto_configure_firefox)
            self.assertFalse(cfg.firefox_disable_ech)

    def test_inspect_firefox_profiles_is_read_only_and_detects_conflicts(self):
        with tempfile.TemporaryDirectory() as td:
            prof = os.path.join(td, "abc.default-release")
            os.makedirs(prof)
            prefs = os.path.join(prof, "prefs.js")
            content = (
                'user_pref("network.proxy.type", 1);\n'
                'user_pref("network.trr.mode", 3);\n'
                'user_pref("network.dns.echconfig.enabled", true);\n'
            )
            with open(prefs, "w", encoding="utf-8") as f:
                f.write(content)

            found = inspect_firefox_profiles(profiles_root=td)
            self.assertEqual(len(found), 1)
            self.assertEqual(
                found[0]["conflicts"],
                ["network.proxy.type=1", "network.trr.mode=3", "ECH=вкл"],
            )
            self.assertEqual(open(prefs, "r", encoding="utf-8").read(), content)


if __name__ == "__main__":
    unittest.main()
