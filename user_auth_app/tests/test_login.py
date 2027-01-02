from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase
from user_auth_app.models import CustomUser

class LoginTests(APITestCase):
    def setUp(self):
        self.url = reverse("login")
        self.password = "StrongPassword123!"
        self.user = CustomUser.objects.create_user(
            email="user@example.de",
            password=self.password,
            is_active=True,
        )

    def test_login_success_set_cookies_200(self):
        data = {"email": "user@example.de", "password": self.password}
        response = self.client.post(self.url, data, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["detail"], "Login successfull")
        self.assertEqual(response.data["user"], {"id": self.user.id, "username": self.user.email})
        self.assertIn("access_token", response.cookies)
        self.assertIn("refresh_token", response.cookies)
        self.assertTrue(response.cookies["access_token"]["httponly"])
        self.assertTrue(response.cookies["refresh_token"]["httponly"])

    def test_login_wrong_password_400(self):
        data = {"email": "user@example.de", "password": "WrongPassword123!"}
        response = self.client.post(self.url, data, format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertNotIn("access_token", response.cookies)

    def test_login_nonexistent_user_400(self):
        data = {"email": "unknown@example.de", "password": self.password}
        response = self.client.post(self.url, data, format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_login_inactive_user_400(self):
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        data = {"email": "user@example.de", "password": self.password}
        response = self.client.post(self.url, data, format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_login_missing_fields_400(self):
        response = self.client.post(self.url, {"email": "user@example.de"}, format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)