import django_rq
from django.contrib.auth.tokens import default_token_generator
from django.utils.encoding import force_bytes, force_str
from django.utils.http import urlsafe_base64_encode, urlsafe_base64_decode
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken
from .serializers import RegistrationSerializer, LoginSerializer
from user_auth_app.tasks import send_activation_email
from user_auth_app.models import CustomUser

class RegistrationView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = RegistrationSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        user = serializer.save()
        uidb64, token = self._generate_activation_data(user)
        self._enqueue_activation_email(user.email, uidb64, token)
        return Response(self._build_response_data(user, token), status=status.HTTP_201_CREATED)

    def _generate_activation_data(self, user):
        uidb64 = urlsafe_base64_encode(force_bytes(user.pk))
        token = default_token_generator.make_token(user)
        return uidb64, token

    def _enqueue_activation_email(self, email, uidb64, token):
        queue = django_rq.get_queue("default")
        queue.enqueue(send_activation_email, email, uidb64, token)

    def _build_response_data(self, user, token):
        return {
            "user": {"id": user.id, "email": user.email},
            "token": token,
        }

class ActivationView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request, uidb64, token):
        user = self._get_user_from_uid(uidb64)
        if not self._is_valid_activation(user, token):
            return Response(
                {"error": "Activation link is invalid or has expired."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        self._activate_user(user)
        return Response(
            {"message": "Account successfully activated."},
            status=status.HTTP_200_OK,
        )

    def _get_user_from_uid(self, uidb64):
        try:
            uid = force_str(urlsafe_base64_decode(uidb64))
            return CustomUser.objects.get(pk=uid)
        except (TypeError, ValueError, OverflowError, CustomUser.DoesNotExist):
            return None

    def _is_valid_activation(self, user, token):
        if user is None or user.is_active:
            return False
        return default_token_generator.check_token(user, token)

    def _activate_user(self, user):
        if not user.is_active:
            user.is_active = True
            user.save(update_fields=["is_active"])

class LoginView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        user = serializer.validated_data["user"]
        response = Response(self._build_response_data(user), status=status.HTTP_200_OK)
        self._set_auth_cookies(response, user)
        return response

    def _build_response_data(self, user):
        return {
            "detail": "Login successful",
            "user": {
                "id": user.id,
                "username": user.email
            },
        }

    def _set_auth_cookies(self, response, user):
        refresh = RefreshToken.for_user(user)
        self._set_cookie(response, "access_token", str(refresh.access_token))
        self._set_cookie(response, "refresh_token", str(refresh))

    def _set_cookie(self, response, key, value):
        response.set_cookie(
            key=key,
            value=value,
            httponly=True,
            secure=False,
            samesite="Lax",
        )

class LogoutView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        refresh_token = request.COOKIES.get("refresh_token")
        if not refresh_token or not self._blacklist_token(refresh_token):
            return Response(
                {"error": "Refresh token is missing or invalid."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        response = Response(
            {"detail": "Logout successful! All tokens will be deleted. Refresh token is now invalid."},
            status=status.HTTP_200_OK,
        )
        self._delete_auth_cookies(response)
        return response

    def _blacklist_token(self, raw_token):
        try:
            token = RefreshToken(raw_token)
            token.blacklist()
            return True
        except TokenError:
            return False

    def _delete_auth_cookies(self, response):
        response.delete_cookie("access_token", samesite="Lax")
        response.delete_cookie("refresh_token", samesite="Lax")