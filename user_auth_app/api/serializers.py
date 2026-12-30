from django.contrib.auth import authenticate
from rest_framework import serializers
from user_auth_app.models import CustomUser

class RegistrationSerializer(serializers.ModelSerializer):
    confirmed_password = serializers.CharField(write_only=True)

    class Meta:
        model = CustomUser
        fields = ["id", "email", "password", "confirmed_password"]
        extra_kwargs = {"password": {"write_only": True}}

    def validate(self, attrs):
        if attrs["password"] != attrs["confirmed_password"]:
            raise serializers.ValidationError({"confirmed_password": "Passwords do not match."})
        return attrs

    def create(self, validated_data):
        validated_data.pop("confirmed_password")
        return CustomUser.objects.create_user(
            email=validated_data["email"],
            password=validated_data["password"],
            is_active=False,
        )

class LoginSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True)

    def validate(self, attrs):
        user = self._authenticate_user(attrs["email"], attrs["password"])
        if not user:
            raise serializers.ValidationError("Invalid email or password")
        if not user.is_active:
            raise serializers.ValidationError("Account ist not active")
        attrs["user"] = user
        return attrs

    def _authenticate_user(self, email, password):
        user = CustomUser.objects.filter(email=email).first()
        if user and not user.is_active and user.check_password(password):
            return user
        return authenticate(email=email, password=password)