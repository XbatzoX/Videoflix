import django_rq
from django.contrib.auth.tokens import default_token_generator
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from .serializers import RegistrationSerializer
from user_auth_app.tasks import send_activation_email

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