import django_rq
from django.contrib.auth.tokens import default_token_generator
from django.utils.encoding import force_bytes, force_str
from django.utils.http import urlsafe_base64_encode, urlsafe_base64_decode
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from .serializers import RegistrationSerializer
from user_auth_app.tasks import send_activation_email
from user_auth_app.models import CustomUser

class RegistrationView(APIView):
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