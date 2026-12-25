import io
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import app as ripple


class RippleApplicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        ripple.DB_PATH = root / "test.sqlite3"
        ripple.UPLOAD_DIR = root / "uploads"
        ripple.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        ripple.ADMIN_PASSWORD = "unit-test-admin-password"
        ripple.init_db()
        ripple.app.config["TESTING"] = True
        self.client = ripple.app.test_client()

    def create_reporter(self, email="reporter@example.com", password="sample-password-123"):
        return self.client.post("/api/auth/register", json={"email": email, "password": password})

    def test_homepage_and_health_endpoint(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        health = self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json()["status"], "ok")

    def tearDown(self):
        self.temp.cleanup()

    def test_demo_data_and_stats_are_available(self):
        response = self.client.get("/api/stats")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertGreaterEqual(data["total"], 40)
        self.assertIn("Road damage", data["categories"])

    def test_map_intelligence_filters_incidents_by_category(self):
        response = self.client.get("/api/intelligence?window=90d&category=Road%20damage")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data["incidents"])
        self.assertTrue(all(item["category"] == "Road damage" for item in data["incidents"]))

    def test_report_submission_persists_and_can_be_tracked(self):
        self.assertEqual(self.create_reporter().status_code, 201)
        response = self.client.post("/api/reports", data={
            "title": "Blocked drain beside the crossing", "category": "Drainage problems",
            "description": "Water has collected beside the crossing.", "location": "Test neighbourhood",
            "latitude": "12.9701", "longitude": "77.6002",
            "occurred_at": datetime.now(timezone.utc).astimezone(ZoneInfo("Asia/Kolkata")).strftime("%Y-%m-%dT%H:%M"),
            "severity": "3",
        })
        self.assertEqual(response.status_code, 201)
        report_id = response.get_json()["report_id"]
        tracked = self.client.get(f"/api/track/{report_id}")
        self.assertEqual(tracked.status_code, 200)
        self.assertEqual(tracked.get_json()["status"], "Submitted")

    def test_report_validation_and_image_signature(self):
        self.assertEqual(self.create_reporter().status_code, 201)
        invalid = self.client.post("/api/reports", data={"title": "incomplete"})
        self.assertEqual(invalid.status_code, 400)
        bad_photo = self.client.post("/api/reports", data={
            "title": "Loose material", "category": "Road damage", "description": "A short description.",
            "location": "Test neighbourhood", "latitude": "12.97", "longitude": "77.60",
            "occurred_at": datetime.now(timezone.utc).astimezone(ZoneInfo("Asia/Kolkata")).strftime("%Y-%m-%dT%H:%M"), "severity": "2",
            "photo": (io.BytesIO(b"not an image"), "fake.png", "image/png"),
        }, content_type="multipart/form-data")
        self.assertEqual(bad_photo.status_code, 400)

    def test_report_requires_an_account_and_passwords_are_hashed(self):
        anonymous = self.client.post("/api/reports", data={})
        self.assertEqual(anonymous.status_code, 401)
        registered = self.create_reporter("person@example.com", "long-enough-test-password")
        self.assertEqual(registered.status_code, 201)
        with ripple.db() as conn:
            user = conn.execute("SELECT email,password_hash FROM users WHERE email=?", ("person@example.com",)).fetchone()
        self.assertEqual(user["email"], "person@example.com")
        self.assertNotEqual(user["password_hash"], "long-enough-test-password")
        self.assertTrue(ripple.check_password_hash(user["password_hash"], "long-enough-test-password"))
        self.assertNotIn("person@example.com", str(self.client.get("/api/incidents?limit=1").get_json()))
        self.assertEqual(self.client.post("/api/auth/logout").status_code, 200)
        denied = self.client.post("/api/auth/login", json={"email": "person@example.com", "password": "wrong-password"})
        self.assertEqual(denied.status_code, 401)
        signed_in = self.client.post("/api/auth/login", json={"email": "person@example.com", "password": "long-enough-test-password"})
        self.assertEqual(signed_in.status_code, 200)
        self.assertTrue(self.client.get("/api/auth/session").get_json()["authenticated"])

    def test_admin_auth_and_incident_status_updates(self):
        incident = self.client.get("/api/incidents?limit=1").get_json()[0]
        denied = self.client.patch(f"/api/admin/incidents/{incident['id']}", json={"verified": True})
        self.assertEqual(denied.status_code, 401)
        login = self.client.post("/api/admin/login", json={"password": ripple.ADMIN_PASSWORD})
        self.assertEqual(login.status_code, 200)
        updated = self.client.patch(f"/api/admin/incidents/{incident['id']}", json={"status": "Resolved", "resolution_notes": "Drain cleared."})
        self.assertEqual(updated.status_code, 200)
        tracked = self.client.get(f"/api/track/{incident['report_id']}").get_json()
        self.assertEqual(tracked["status"], "Resolved")
        self.assertEqual(tracked["resolution_notes"], "Drain cleared.")

    def test_hotspot_can_be_reviewed_by_admin(self):
        login = self.client.post("/api/admin/login", json={"password": ripple.ADMIN_PASSWORD})
        self.assertEqual(login.status_code, 200)
        intelligence = self.client.get("/api/intelligence?window=30d").get_json()
        self.assertTrue(intelligence["hotspots"])
        hotspot = intelligence["hotspots"][0]
        response = self.client.post(f"/api/admin/hotspots/{hotspot['id']}", json={
            "action": "verify", "note": "Confirmed during review.",
            "report_ids": [x["report_id"] for x in hotspot["reports"]],
        })
        self.assertEqual(response.status_code, 200)
        refreshed = self.client.get("/api/intelligence?window=30d").get_json()
        reviewed = next(x for x in refreshed["hotspots"] if x["id"] == hotspot["id"])
        self.assertEqual(reviewed["review_status"], "Verified")
        self.assertEqual(reviewed["verified_count"], reviewed["report_count"])


if __name__ == "__main__":
    unittest.main()
