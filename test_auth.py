import time
import unittest
from unittest.mock import patch
from app import app, limiter
from db import (
    init_db,
    create_or_update_user,
    delete_user,
    get_firestore_client,
    is_birthday_mode_enabled,
    set_birthday_mode,
    INACTIVITY_TIMEOUT_SECONDS,
)


class AuthTestCase(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        limiter.reset()
        self.client = app.test_client()
        with app.app_context():
            init_db()
            delete_user("tester")
            delete_user("admin_tester")
            delete_user("created_student")
            create_or_update_user("tester", "mypassword123", is_superuser=False)

    def tearDown(self):
        limiter.reset()
        with app.app_context():
            delete_user("tester")
            delete_user("admin_tester")
            delete_user("created_student")

    def test_unauthenticated_redirects_to_login(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_healthz(self):
        response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data.decode(), "OK")

    def test_login_failed(self):
        response = self.client.post(
            "/login",
            data={"username": "tester", "password": "wrongpassword"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Invalid username or password", response.data)

    def test_login_success_and_home_display(self):
        response = self.client.post(
            "/login",
            data={"username": "tester", "password": "mypassword123"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Hello!", response.data)
        self.assertIn(b"tester", response.data)

    def test_logout(self):
        # 1. Log in
        self.client.post(
            "/login",
            data={"username": "tester", "password": "mypassword123"},
            follow_redirects=True,
        )
        with self.client.session_transaction() as sess:
            csrf = sess.get("csrf_token")

        # 2. Log out with valid CSRF token
        response = self.client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"You have been logged out", response.data)

        # Accessing / again should redirect
        res_after = self.client.get("/")
        self.assertEqual(res_after.status_code, 302)

    def test_logout_csrf_protection(self):
        # 1. Log in
        self.client.post(
            "/login",
            data={"username": "tester", "password": "mypassword123"},
            follow_redirects=True,
        )

        # 2. Attempt logout without CSRF token (simulating external attacker form)
        res_no_csrf = self.client.post("/logout")
        self.assertEqual(res_no_csrf.status_code, 403)

        # 3. Attempt logout with forged/wrong CSRF token
        res_bad_csrf = self.client.post("/logout", data={"csrf_token": "forged_token_12345"})
        self.assertEqual(res_bad_csrf.status_code, 403)

        # 4. User session should still be active and safe
        res_home = self.client.get("/")
        self.assertEqual(res_home.status_code, 200)
        self.assertIn(b"Hello!", res_home.data)

    def test_logout_invalidates_server_session(self):
        # 1. Log in
        self.client.post(
            "/login",
            data={"username": "tester", "password": "mypassword123"},
            follow_redirects=True,
        )
        with self.client.session_transaction() as sess:
            csrf = sess.get("csrf_token")

        # 2. Extract cookie before logout (simulating friend capturing the session)
        session_cookie = self.client.get_cookie("session")
        self.assertIsNotNone(session_cookie)

        # 3. Legitimate user logs out
        res = self.client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"You have been logged out", res.data)

        # 4. Attacker injects the copied cookie into a new client
        attacker_client = app.test_client()
        attacker_client.set_cookie("session", session_cookie.value)

        # 5. Attacker tries to access protected home page
        replay_response = attacker_client.get("/", follow_redirects=True)
        self.assertEqual(replay_response.status_code, 200)
        # Should be redirected to /login with session expired warning
        self.assertIn(b"Your session has expired or was terminated", replay_response.data)

    def test_inactivity_timeout_after_10_minutes(self):
        # 1. Log in
        self.client.post(
            "/login",
            data={"username": "tester", "password": "mypassword123"},
            follow_redirects=True,
        )

        # 2. Verify access works immediately
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)

        # 3. Simulate 11 minutes (660 seconds) of inactivity by aging last_active_at in Firestore
        fs = get_firestore_client()
        try:
            from google.cloud.firestore_v1.base_query import FieldFilter
            query = fs.collection("sessions").where(filter=FieldFilter("user_id", "==", "tester"))
        except Exception:
            query = fs.collection("sessions").where("user_id", "==", "tester")
        for s in query.stream():
            s.reference.update({"last_active_at": int(time.time()) - (INACTIVITY_TIMEOUT_SECONDS + 60)})

        # 4. Attempt to access / after inactivity
        expired_res = self.client.get("/", follow_redirects=True)
        self.assertEqual(expired_res.status_code, 200)
        self.assertIn(b"Your session has expired or was terminated", expired_res.data)

    def test_user_agent_mismatch_blocks_replay(self):
        # 1. Log in with Chrome User-Agent
        ua_original = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0"
        self.client.post(
            "/login",
            data={"username": "tester", "password": "mypassword123"},
            headers={"User-Agent": ua_original},
            follow_redirects=True,
        )

        # 2. Save cookie
        session_cookie = self.client.get_cookie("session")
        self.assertIsNotNone(session_cookie)

        # 3. Attacker uses cookie on a different device/browser (e.g. Firefox on Mac)
        attacker = app.test_client()
        attacker.set_cookie("session", session_cookie.value)

        ua_attacker = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:109.0) Gecko/20100101 Firefox/119.0"
        res = attacker.get("/", headers={"User-Agent": ua_attacker}, follow_redirects=True)
        self.assertIn(b"Your session has expired or was terminated", res.data)

    def test_missing_user_agent_blocks_replay(self):
        # 1. Log in with legitimate browser User-Agent
        ua_original = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0"
        self.client.post(
            "/login",
            data={"username": "tester", "password": "mypassword123"},
            headers={"User-Agent": ua_original},
            follow_redirects=True,
        )

        # 2. Save session cookie
        session_cookie = self.client.get_cookie("session")
        self.assertIsNotNone(session_cookie)

        # 3. Attacker uses cookie using curl/script with EMPTY or OMITTED User-Agent
        attacker = app.test_client()
        attacker.set_cookie("session", session_cookie.value)

        # Empty User-Agent
        res = attacker.get("/", headers={"User-Agent": ""}, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Your session has expired or was terminated", res.data)

        # Omitted User-Agent header completely
        attacker2 = app.test_client()
        attacker2.set_cookie("session", session_cookie.value)
        res2 = attacker2.get("/", environ_base={"HTTP_USER_AGENT": ""}, follow_redirects=True)
        self.assertEqual(res2.status_code, 200)
        self.assertIn(b"Your session has expired or was terminated", res2.data)

    def test_rate_limit_per_ip_get(self):
        # Limit is 3 per minute per IP
        for _ in range(3):
            res = self.client.get("/login", environ_base={"REMOTE_ADDR": "10.0.0.1"})
            self.assertEqual(res.status_code, 200)

        # 4th should be 429
        res = self.client.get("/login", environ_base={"REMOTE_ADDR": "10.0.0.1"})
        self.assertEqual(res.status_code, 429)
        self.assertIn(b"Too Many Requests", res.data)

    def test_rate_limit_per_ip_post(self):
        # Limit is 3 per minute per IP
        for _ in range(3):
            res = self.client.post(
                "/login",
                data={"username": "tester", "password": "bad"},
                environ_base={"REMOTE_ADDR": "10.0.0.2"},
            )
            self.assertEqual(res.status_code, 302)

        # 4th should be 429
        res = self.client.post(
            "/login",
            data={"username": "tester", "password": "bad"},
            environ_base={"REMOTE_ADDR": "10.0.0.2"},
        )
        self.assertEqual(res.status_code, 429)
        self.assertIn(b"Too Many Requests", res.data)

    def test_rate_limit_global_post(self):
        # Limit is 15 overall per minute
        for i in range(15):
            res = self.client.post(
                "/login",
                data={"username": "tester", "password": "bad"},
                environ_base={"REMOTE_ADDR": f"192.168.2.{i+1}"},
            )
            self.assertEqual(res.status_code, 302)

        # 16th across different IP should hit global limit 429
        res = self.client.post(
            "/login",
            data={"username": "tester", "password": "bad"},
            environ_base={"REMOTE_ADDR": "192.168.2.99"},
        )
        self.assertEqual(res.status_code, 429)

    def test_progress_tracking(self):
        from db import (
            get_user_progress,
            update_checklist_item,
            update_topic_completion,
            save_quiz_result,
        )

        prog = get_user_progress("tester")
        self.assertEqual(prog["completed_topics"], [])
        self.assertEqual(prog["checklist"], {})
        self.assertEqual(prog["quiz_scores"], {})

        # 1. Update checklist item
        update_checklist_item("tester", "intro_video_1", True)
        prog = get_user_progress("tester")
        self.assertTrue(prog["checklist"].get("intro_video_1"))

        # 2. Complete a topic
        update_topic_completion("tester", "variables", True)
        prog = get_user_progress("tester")
        self.assertIn("variables", prog["completed_topics"])

        # 3. Save quiz result
        save_quiz_result("tester", "quiz_variables", score=5, total=5, passed=True)
        prog = get_user_progress("tester")
        self.assertIn("quiz_variables", prog["quiz_scores"])
        self.assertEqual(prog["quiz_scores"]["quiz_variables"]["score"], 5)
        self.assertTrue(prog["quiz_scores"]["quiz_variables"]["passed"])

    def test_student_blocked_from_admin(self):
        # 1. Log in as regular student
        self.client.post(
            "/login",
            data={"username": "tester", "password": "mypassword123"},
            follow_redirects=True,
        )

        # 2. Attempt to access /admin -> should be 403 Forbidden
        response = self.client.get("/admin")
        self.assertEqual(response.status_code, 403)

    def test_superuser_can_access_admin_and_manage_users(self):
        # 1. Create superuser
        create_or_update_user("admin_tester", "adminpass123", is_superuser=True)

        # 2. Log in as superuser
        login_res = self.client.post(
            "/login",
            data={"username": "admin_tester", "password": "adminpass123"},
            follow_redirects=True,
        )
        self.assertEqual(login_res.status_code, 200)
        self.assertIn(b"Admin Dashboard", login_res.data)

        # 3. Access /admin
        admin_res = self.client.get("/admin")
        self.assertEqual(admin_res.status_code, 200)
        self.assertIn(b"Registered Accounts", admin_res.data)

        with self.client.session_transaction() as sess:
            csrf = sess.get("csrf_token")

        # 4. Superuser creates a new user via /admin/create-user
        create_res = self.client.post(
            "/admin/create-user",
            data={"username": "created_student", "password": "studentpass", "csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertEqual(create_res.status_code, 200)
        self.assertIn(b"created_student", create_res.data)

        # 5. Superuser deletes the new user via /admin/delete-user
        delete_res = self.client.post(
            "/admin/delete-user",
            data={"username": "created_student", "csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertEqual(delete_res.status_code, 200)
        self.assertIn(b"permanently deleted", delete_res.data)

    def test_superuser_cannot_delete_self(self):
        # 1. Create and log in as superuser
        create_or_update_user("admin_tester", "adminpass123", is_superuser=True)
        self.client.post(
            "/login",
            data={"username": "admin_tester", "password": "adminpass123"},
            follow_redirects=True,
        )

        with self.client.session_transaction() as sess:
            csrf = sess.get("csrf_token")

        # 2. Attempt to delete self
        res = self.client.post(
            "/admin/delete-user",
            data={"username": "admin_tester", "csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"You cannot delete your own active superuser account", res.data)

    def test_birthday_mode_and_admin_toggle(self):
        original_state = is_birthday_mode_enabled()
        try:
            # 1. Default / enabled state: student login triggers birthday modal immediately
            set_birthday_mode(True)
            self.assertTrue(is_birthday_mode_enabled())

            bday_res = self.client.post(
                "/login",
                data={"username": "tester", "password": "mypassword123"},
                follow_redirects=True,
            )
            self.assertEqual(bday_res.status_code, 200)
            self.assertIn(b"HAPPY BIRTHDAY, TESTER!", bday_res.data)
            self.assertIn(b"setTimeout(() => window.openBirthdayCelebration(), 180)", bday_res.data)

            # Refresh keeps banner active without re-popping modal
            refresh_res = self.client.get("/")
            self.assertEqual(refresh_res.status_code, 200)
            self.assertIn(b"Replay Fireworks", refresh_res.data)
            self.assertNotIn(b"setTimeout(() => window.openBirthdayCelebration(), 180)", refresh_res.data)

            # Student is blocked from /admin/toggle-birthday (403)
            with self.client.session_transaction() as sess:
                student_csrf = sess.get("csrf_token")
            blocked_res = self.client.post(
                "/admin/toggle-birthday",
                data={"enabled": "false", "csrf_token": student_csrf},
            )
            self.assertEqual(blocked_res.status_code, 403)
            self.client.post("/logout", data={"csrf_token": student_csrf})

            # 2. Superuser turns Birthday Mode OFF via /admin/toggle-birthday
            create_or_update_user("admin_tester", "adminpass123", is_superuser=True)
            self.client.post(
                "/login",
                data={"username": "admin_tester", "password": "adminpass123"},
                follow_redirects=True,
            )
            with self.client.session_transaction() as sess:
                admin_csrf = sess.get("csrf_token")

            toggle_off_res = self.client.post(
                "/admin/toggle-birthday",
                data={"enabled": "false", "csrf_token": admin_csrf},
                follow_redirects=True,
            )
            self.assertEqual(toggle_off_res.status_code, 200)
            self.assertIn(b"Birthday Mode disabled", toggle_off_res.data)
            self.assertFalse(is_birthday_mode_enabled())

            # Preview still works for superuser even when OFF
            preview_res = self.client.get("/?birthday_preview=1")
            self.assertEqual(preview_res.status_code, 200)
            self.assertIn(b"HAPPY BIRTHDAY, ADMIN_TESTER!", preview_res.data)

            self.client.post("/logout", data={"csrf_token": admin_csrf})

            # 3. With Birthday Mode OFF, student login does NOT show birthday modal or banner
            normal_res = self.client.post(
                "/login",
                data={"username": "tester", "password": "mypassword123"},
                follow_redirects=True,
            )
            self.assertEqual(normal_res.status_code, 200)
            self.assertNotIn(b"HAPPY BIRTHDAY", normal_res.data)

            # Student cannot force preview
            student_preview = self.client.get("/?birthday_preview=1")
            self.assertNotIn(b"HAPPY BIRTHDAY", student_preview.data)

            # Playground birthday gift uses logged-in username directly without input() prompt
            pg_res = self.client.get("/playground?template=birthday")
            self.assertEqual(pg_res.status_code, 200)
            self.assertIn(b"SECRET BIRTHDAY GIFT UNLOCKED", pg_res.data)
            self.assertIn(b'hero = "tester"', pg_res.data)
            self.assertNotIn(b"Enter the Birthday Hero", pg_res.data)
        finally:
            # Always restore Firestore state so tests don't alter live setting
            set_birthday_mode(original_state)


if __name__ == "__main__":
    unittest.main()
