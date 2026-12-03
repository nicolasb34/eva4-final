import hashlib

from django.conf import settings
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken
from rest_framework_simplejwt.utils import datetime_from_epoch
from drf_spectacular.extensions import OpenApiAuthenticationExtension

from .models import TokenActivo, TokenListaNegra

ACCESS_MAX_AGE = int(settings.SIMPLE_JWT['ACCESS_TOKEN_LIFETIME'].total_seconds())
REFRESH_MAX_AGE = int(settings.SIMPLE_JWT['REFRESH_TOKEN_LIFETIME'].total_seconds())


def hashear_token(raw_token: str) -> str:
    """Convierte el JWT plano en un hash SHA-256 para guardarlo en la BD (nunca se guarda el token en claro)."""
    return hashlib.sha256(raw_token.encode('utf-8')).hexdigest()


# ==========================================
# Registro de sesiones (tabla TokenActivo)
# ==========================================
def registrar_token(user, token, tipo):
    """Guarda el JWT (hasheado) en la tabla de sesiones, asociado al usuario y con su expiración."""
    TokenActivo.objects.create(
        user=user,
        token_hash=hashear_token(str(token)),
        tipo=tipo,
        expira_en=datetime_from_epoch(token['exp']),
    )


def emitir_tokens(user):
    """Genera el par JWT (refresh + access) y registra ambos en la BD."""
    refresh = RefreshToken.for_user(user)
    access = refresh.access_token
    registrar_token(user, refresh, 'refresh')
    registrar_token(user, access, 'access')
    return access, refresh


def revocar(token_hash, tipo, motivo):
    """Mueve un token de TokenActivo a TokenListaNegra."""
    TokenListaNegra.objects.get_or_create(token_hash=token_hash, defaults={'tipo': tipo, 'motivo': motivo})
    TokenActivo.objects.filter(token_hash=token_hash).delete()


def revocar_sesion(user, motivo='logout'):
    """Revoca TODOS los tokens activos del usuario (cierre de sesión)."""
    for t in TokenActivo.objects.filter(user=user):
        revocar(t.token_hash, t.tipo, motivo)


# ==========================================
# Validación
# ==========================================
def _validar(raw_token, clase, tipo):
    token_hash = hashear_token(raw_token)

    # 1. Lista negra: token revocado (logout) o expirado
    if TokenListaNegra.objects.filter(token_hash=token_hash).exists():
        raise AuthenticationFailed(f'{tipo.capitalize()} token revocado (lista negra).')

    # 2. Firma, tipo y expiración del JWT
    try:
        jwt = clase(raw_token)
    except TokenError:
        # Si era un token nuestro que venció, se manda a la lista negra
        if TokenActivo.objects.filter(token_hash=token_hash).exists():
            revocar(token_hash, tipo, 'expirado')
        raise AuthenticationFailed(f'{tipo.capitalize()} token inválido o expirado.')

    # 3. Debe estar registrado como sesión activa en la BD
    try:
        token_obj = TokenActivo.objects.select_related('user').get(token_hash=token_hash, tipo=tipo)
    except TokenActivo.DoesNotExist:
        raise AuthenticationFailed(f'{tipo.capitalize()} token no registrado en sesiones activas.')
    return token_obj, jwt


def validar_access(raw_token):
    return _validar(raw_token, AccessToken, 'access')[0]


def renovar_access(raw_refresh):
    """Valida el refresh token y emite un access token nuevo. Devuelve (user, nuevo_access)."""
    refresh_obj, refresh = _validar(raw_refresh, RefreshToken, 'refresh')
    access = refresh.access_token
    registrar_token(refresh_obj.user, access, 'access')
    return refresh_obj.user, access


def resolver_sesion(request):
    """
    Sesión persistente para las vistas HTML: usa la cookie access_token y, si venció,
    la renueva con la cookie refresh_token. Devuelve (user, nuevo_access_o_None).
    """
    raw_access = request.COOKIES.get('access_token')
    if raw_access:
        try:
            return validar_access(raw_access).user, None
        except AuthenticationFailed:
            pass
    raw_refresh = request.COOKIES.get('refresh_token')
    if not raw_refresh:
        raise AuthenticationFailed('No hay sesión.')
    return renovar_access(raw_refresh)


def set_cookie_access(response, access):
    response.set_cookie('access_token', str(access), httponly=True, secure=False, samesite='Lax', max_age=ACCESS_MAX_AGE)


def set_cookie_refresh(response, refresh):
    response.set_cookie('refresh_token', str(refresh), httponly=True, secure=False, samesite='Lax', max_age=REFRESH_MAX_AGE)


# ==========================================
# Autenticación DRF: header "Authorization: Bearer <access>" o cookie access_token
# ==========================================
def obtener_access(request):
    header = request.META.get('HTTP_AUTHORIZATION', '')
    if header.startswith('Bearer '):
        return header[7:].strip()
    return request.COOKIES.get('access_token')


class JWTAuthentication(BaseAuthentication):
    def authenticate(self, request):
        raw_token = obtener_access(request)
        if not raw_token:
            return None  # sin token -> IsAuthenticated responde 401
        token_obj = validar_access(raw_token)
        return (token_obj.user, token_obj)

    def authenticate_header(self, request):
        # Hace que DRF responda 401 (no 403) cuando falta el token o es inválido
        return 'Bearer realm="api"'


# Documentación del esquema de autenticación en Swagger
class JWTAuthScheme(OpenApiAuthenticationExtension):
    target_class = 'club_app.authentication.JWTAuthentication'
    name = ['jwtAuth', 'cookieAuth']

    def get_security_definition(self, auto_schema):
        return [
            {
                'type': 'http',
                'scheme': 'bearer',
                'bearerFormat': 'JWT',
                'description': 'Access Token JWT obtenido en /api/login/. Header: Authorization: Bearer <access>',
            },
            {
                'type': 'apiKey',
                'in': 'cookie',
                'name': 'access_token',
                'description': 'El login también deja el Access Token en la cookie HttpOnly access_token.',
            },
        ]
