from django.conf import settings
from django.core.mail import send_mail

def send_activation_email(email, uidb64, token):
    frontend_url = "http://127.0.0.1:5500"
    activation_link = f"{frontend_url}/pages/auth/activate.html?uid={uidb64}&token={token}"
    subject = "Confirm your email"
    message = f"Please activate your account using the following link: \n{activation_link}"
    send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [email], fail_silently=False)