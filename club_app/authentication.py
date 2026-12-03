import hashlib
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from drf_spectacular.extensions import OpenApiAuthenticationExtension
from .models import TokenActivo, TokenListaNegra


def hashear_token(raw_token: str) -> str:
    """Convierte el token plano en un hash SHA-256 seguro para la BD."""
    return hashlib.sha256(raw_token.encode('utf-8')).hexdigest()


class CookieTokenAuthentication(BaseAuthentication):
    def authenticate(self, request):
        raw_token = request.COOKIES.get('access_token')
        if not raw_token:
            return None

        token_hash = hashear_token(raw_token)

        # 1. Verificar si está en la lista negra
        if TokenListaNegra.objects.filter(token_hash=token_hash).exists():
            raise AuthenticationFailed('Token en lista negra. No se puede reutilizar.')

        # 2. Buscar en tokens activos (solo tipo access)
        try:
            token_obj = TokenActivo.objects.select_related('user').get(token_hash=token_hash, tipo='access')
        except TokenActivo.DoesNotExist:
            raise AuthenticationFailed('Token inválido o inexistente.')

        # 3. Verificar expiración: si expiró, manda ACCESS y REFRESH a la lista negra
        if token_obj.esta_expirado():
            # Enviar access_token a la lista negra
            TokenListaNegra.objects.get_or_create(
                token_hash=token_hash,
                defaults={'tipo': 'access', 'motivo': 'expirado'}
            )
            token_obj.delete()

            # Enviar también el refresh_token a la lista negra
            raw_refresh = request.COOKIES.get('refresh_token')
            if raw_refresh:
                refresh_hash = hashear_token(raw_refresh)
                TokenListaNegra.objects.get_or_create(
                    token_hash=refresh_hash,
                    defaults={'tipo': 'refresh', 'motivo': 'expirado'}
                )
                TokenActivo.objects.filter(token_hash=refresh_hash, tipo='refresh').delete()

            raise AuthenticationFailed('Tokens expirados. Access y Refresh enviados a la lista negra.')

        return (token_obj.user, token_obj)


# Extensión para que Swagger (drf-spectacular) documente la autenticación por Cookie
class CookieTokenAuthScheme(OpenApiAuthenticationExtension):
    target_class = 'club_app.authentication.CookieTokenAuthentication'
    name = 'cookieAuth'

    def get_security_definition(self, auto_schema):
        return {
            'type': 'apiKey',
            'in': 'cookie',
            'name': 'access_token',
        }