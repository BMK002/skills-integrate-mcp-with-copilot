import sys
import tempfile
import unittest
from pathlib import Path

from fastapi import HTTPException

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import app as app_module
from auth import AuthStore


class AuthStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.auth_file = Path(self.temp_dir.name) / "auth_data.json"
        self.store = AuthStore(self.auth_file)
        self.store.bootstrap_owner(
            "owner@mergington.edu",
            "owner-password-123",
            ["Chess Club"],
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_passwords_are_hashed_and_sessions_can_be_revoked(self):
        saved_data = self.auth_file.read_text(encoding="utf-8")
        self.assertNotIn("owner-password-123", saved_data)

        token = self.store.login("owner@mergington.edu", "owner-password-123")
        self.assertEqual(
            self.store.authenticate(f"Bearer {token}"),
            "owner@mergington.edu",
        )

        self.store.logout(f"Bearer {token}")
        with self.assertRaises(HTTPException) as error:
            self.store.authenticate(f"Bearer {token}")
        self.assertEqual(error.exception.status_code, 401)

    def test_owner_can_provision_an_account_and_assign_scoped_permissions(self):
        self.store.assign_role(
            "Chess Club",
            "leader@mergington.edu",
            "leader",
            "leader-password-123",
        )
        self.assertTrue(
            self.store.has_permission(
                "Chess Club", "leader@mergington.edu", "manage_participants"
            )
        )
        self.assertFalse(
            self.store.has_permission(
                "Chess Club", "leader@mergington.edu", "manage_roles"
            )
        )

        restored_store = AuthStore(self.auth_file)
        self.assertEqual(
            restored_store.activity_role("Chess Club", "leader@mergington.edu"),
            "leader",
        )
        token = restored_store.login("leader@mergington.edu", "leader-password-123")
        self.assertTrue(token)

    def test_activity_must_keep_an_owner(self):
        with self.assertRaises(ValueError):
            self.store.remove_role("Chess Club", "owner@mergington.edu")

        with self.assertRaises(ValueError):
            self.store.assign_role(
                "Chess Club",
                "owner@mergington.edu",
                "moderator",
            )

    def test_new_accounts_require_a_strong_password(self):
        with self.assertRaisesRegex(ValueError, "at least 12 characters"):
            self.store.assign_role(
                "Chess Club",
                "new-staff@mergington.edu",
                "moderator",
                "short",
            )

        self.assertIsNone(self.store.activity_role("Chess Club", "new-staff@mergington.edu"))


class ActivityRoleApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.store = AuthStore(Path(self.temp_dir.name) / "auth_data.json")
        self.store.bootstrap_owner(
            "owner@mergington.edu",
            "owner-password-123",
            ["Chess Club"],
        )
        self.store.assign_role(
            "Chess Club",
            "moderator@mergington.edu",
            "moderator",
            "moderator-password-123",
        )
        self.previous_store = app_module.auth_store
        app_module.auth_store = self.store
        self.participants = list(app_module.activities["Chess Club"]["participants"])

    def tearDown(self):
        app_module.auth_store = self.previous_store
        app_module.activities["Chess Club"]["participants"] = self.participants
        self.temp_dir.cleanup()

    def test_unassigned_user_cannot_remove_participants(self):
        with self.assertRaises(HTTPException) as error:
            app_module.unregister_from_activity(
                "Chess Club",
                self.participants[0],
                current_user="student@mergington.edu",
            )
        self.assertEqual(error.exception.status_code, 403)

    def test_assigned_moderator_can_remove_participants(self):
        response = app_module.unregister_from_activity(
            "Chess Club",
            self.participants[0],
            current_user="moderator@mergington.edu",
        )
        self.assertIn(self.participants[0], response["message"])
        self.assertNotIn(
            self.participants[0],
            app_module.activities["Chess Club"]["participants"],
        )

    def test_only_owner_can_manage_activity_roles(self):
        assignment = app_module.RoleAssignmentRequest(
            email="new-staff@mergington.edu",
            role="moderator",
            password="new-staff-password-123",
        )
        with self.assertRaises(HTTPException) as error:
            app_module.assign_activity_role(
                "Chess Club",
                assignment,
                current_user="moderator@mergington.edu",
            )
        self.assertEqual(error.exception.status_code, 403)

        app_module.assign_activity_role(
            "Chess Club",
            assignment,
            current_user="owner@mergington.edu",
        )
        self.assertEqual(
            self.store.activity_role("Chess Club", "new-staff@mergington.edu"),
            "moderator",
        )


if __name__ == "__main__":
    unittest.main()
