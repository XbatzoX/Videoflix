from django.contrib.auth.tokens import default_token_generator
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode
from rest_framework import status
from rest_framework.test import APITestCase
from user_auth_app.models import CustomUser

class AccountActivationTests(APITestCase):
    def setUp(self):
        self.user = CustomUser.objects.create_user(
            email = "testUser@example.de",
            password="StrongPassword123!",
            is_active = False,
        )
        self.uidb64 = urlsafe_base64_encode(force_bytes(self.user.pk))
        self.token = default_token_generator.make_token(self.user)

    def test_activate_account_success_200(self):
        url = reverse("activate", kwargs={"uidb64": self.uidb64, "token": self.token})
        response = self.client.get(url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data, {"message": "Account successfully activated."})
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_active)

    def test_activate_account_invalid_token_400(self):
        url = reverse("activate", kwargs={"uidb64": self.uidb64, "token": "invalid-token"})
        response = self.client.get(url)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_active)

    def test_activate_account_invalid_uid_400(self):
        url = reverse("activate", kwargs={"uidb64": "invalid-uid", "token": self.token})
        response = self.client.get(url)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_activate_account_nonexistent_user_400(self):
        fake_uid = urlsafe_base64_encode(force_bytes(999))
        url = reverse("activate", kwargs={"uidb64": fake_uid, "token": self.token})
        response = self.client.get(url)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_activate_account_reused_token_400(self):
        url = reverse("activate", kwargs={"uidb64": self.uidb64, "token": self.token})
        self.client.get(url)
        second_response = self.client.get(url)
        self.assertEqual(second_response.status_code, status.HTTP_400_BAD_REQUEST)
