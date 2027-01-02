from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase
from rest_framework_simplejwt.tokens import RefreshToken
from user_auth_app.models import CustomUser

class LogoutTests(APITestCase):
    def setUp(self):
        self.url = reverse("logout")
        self.user = CustomUser.objects.create_user(
            email="user@example.de",
            password="StrongPassword123!",
            is_active=True
        )
        self.refresh = RefreshToken.for_user(self.user)

    def test_logout_success_deletes_cookies_200(self):
        self.client.cookies["refresh_token"] = str(self.refresh)
        self.client.cookies["access_token"] = str(self.refresh.access_token)
        response = self.client.post(self.url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            response.data["detail"],
            "Logout successful! All tokens will be deleted. Refresh token is now invalid.",
        )
        self.assertEqual(response.cookies["access_token"].value, "")
        self.assertEqual(response.cookies["refresh_token"].value, "")

    def test_logout_missing_refresh_token_400(self):
        response = self.client.post(self.url)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_logout_invalid_refresh_token_400(self):
        self.client.cookies["refresh_token"] = "invalid-token-string"
        response = self.client.post(self.url)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_logout_blacklisted_token_cannot_be_reused_400(self):
        self.client.cookies["refresh_token"] = str(self.refresh)
        self.client.post(self.url)
        self.client.cookies["refresh_token"] = str(self.refresh)
        second_response = self.client.post(self.url)
        self.assertEqual(second_response.status_code, status.HTTP_400_BAD_REQUEST)
