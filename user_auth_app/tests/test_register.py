from unittest.mock import patch
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase
from user_auth_app.models import CustomUser

class RegistrationTests(APITestCase):
    def setUp(self):
        self.url = reverse("register")
        self.valid_payload = {
            "email": "user@example.de",
            "password": "StrongPassword123!",
            "confirmed_password": "StrongPassword123!",
        }

    @patch("user_auth_app.api.views.django_rq.get_queue")
    def test_register_success_returns_201(self, mock_get_queue):
        response = self.client.post(self.url, self.valid_payload, format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("token", response.data)
        self.assertEqual(response.data["user"]["email"], "user@example.de")
        self.assertFalse(CustomUser.objects.get(email="user@example.de").is_active)
        mock_get_queue.return_value.enqueue.assert_called_once()

    def test_register_password_mismatch_returns_400(self):
        payload = {**self.valid_payload, "confirmed_password": "WrongPassword"}
        response = self.client.post(self.url, payload, format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_register_duplicate_email_returns_400(self):
        CustomUser.objects.create_user(email="user@example.de", password="StrongPassword123!")
        response = self.client.post(self.url, self.valid_payload, format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)