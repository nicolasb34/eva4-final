from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone

class Jugador(models.Model):
    nombre = models.CharField(max_length=100)
    posicion = models.CharField(max_length=50)
    dorsal = models.IntegerField()
    activo = models.BooleanField(default=True)

    def __str__(self):
        return f"{self.dorsal} - {self.nombre}"


class TokenActivo(models.Model):
    TIPO_CHOICES = [
        ('access', 'Access Token'),
        ('refresh', 'Refresh Token'),
    ]
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='tokens_activos')
    token_hash = models.CharField(max_length=64, unique=True)
    tipo = models.CharField(max_length=10, choices=TIPO_CHOICES, default='access')
    creado_en = models.DateTimeField(auto_now_add=True)
    expira_en = models.DateTimeField()

    def esta_expirado(self):
        return timezone.now() > self.expira_en

    def __str__(self):
        return f"{self.tipo.upper()} de {self.user.username}"


class TokenListaNegra(models.Model):
    token_hash = models.CharField(max_length=64, unique=True)
    tipo = models.CharField(max_length=10, default='access')
    fecha_revocacion = models.DateTimeField(auto_now_add=True)
    motivo = models.CharField(max_length=50, default='expirado')  # 'expirado' o 'logout'

    def __str__(self):
        return f"Revocado ({self.tipo} - {self.motivo}): {self.token_hash[:12]}..."