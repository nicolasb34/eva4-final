from django.contrib.auth import authenticate
from django.shortcuts import render, redirect
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes, authentication_classes
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from drf_spectacular.utils import extend_schema, OpenApiExample, inline_serializer
from rest_framework import serializers
from rest_framework_simplejwt.utils import datetime_from_epoch

from .authentication import (
    emitir_tokens, renovar_access, resolver_sesion, revocar_sesion, hashear_token,
    obtener_access, set_cookie_access, set_cookie_refresh,
)
from .decorators import login_requerido
from .models import Jugador, TokenActivo
from .serializers import JugadorSerializer


# ==========================================
# 1. VISTAS DEL FRONTEND (protegidas con el decorador login_requerido)
# ==========================================
@login_requerido
def vista_inicio(request):
    return render(request, 'club_app/inicio.html')

def vista_login(request):
    # Si ya hay una sesión válida (aunque se haya cerrado el navegador), no pide login de nuevo
    try:
        _, nuevo_access = resolver_sesion(request)
    except AuthenticationFailed:
        return render(request, 'club_app/login.html')
    response = redirect('front_inicio')
    if nuevo_access:
        set_cookie_access(response, nuevo_access)
    return response

@login_requerido
def vista_crear(request):
    return render(request, 'club_app/crear.html')

@login_requerido
def vista_detalle(request, pk):
    return render(request, 'club_app/detalle.html', {'pk': pk})

@login_requerido
def vista_editar(request, pk):
    return render(request, 'club_app/editar.html', {'pk': pk})

@login_requerido
def vista_eliminar(request, pk):
    return render(request, 'club_app/eliminar.html', {'pk': pk})


# ==========================================
# 2. AUTENTICACIÓN JWT (ACCESS + REFRESH) CON SESIONES EN BD Y LISTA NEGRA
# ==========================================
ErrorSerializer = inline_serializer('Error', {'error': serializers.CharField()})
MensajeSerializer = inline_serializer('Mensaje', {'mensaje': serializers.CharField()})


@extend_schema(
    tags=['auth'],
    request=inline_serializer('LoginRequest', {
        'username': serializers.CharField(),
        'password': serializers.CharField(),
    }),
    responses={
        200: inline_serializer('LoginResponse', {
            'mensaje': serializers.CharField(),
            'access': serializers.CharField(help_text='Access Token JWT (15 min). Usar como Authorization: Bearer <access>'),
            'refresh': serializers.CharField(help_text='Refresh Token JWT (7 días). Usar en /api/refresh/'),
            'access_expira_en': serializers.DateTimeField(),
            'refresh_expira_en': serializers.DateTimeField(),
        }),
        400: ErrorSerializer,
        401: ErrorSerializer,
    },
    examples=[OpenApiExample('Login', value={'username': 'admin', 'password': 'admin123'}, request_only=True)],
)
@api_view(['POST'])
@authentication_classes([])
@permission_classes([AllowAny])
def api_login(request):
    """Valida credenciales, genera Access y Refresh Token (JWT), los registra en la BD y los devuelve en el JSON y en cookies HttpOnly."""
    username = request.data.get('username')
    password = request.data.get('password')
    if not username or not password:
        return Response({'error': 'Debe enviar username y password.'}, status=status.HTTP_400_BAD_REQUEST)

    user = authenticate(username=username, password=password)
    if not user:
        return Response({'error': 'Credenciales inválidas'}, status=status.HTTP_401_UNAUTHORIZED)

    access, refresh = emitir_tokens(user)
    response = Response({
        'mensaje': 'Login exitoso',
        'access': str(access),
        'refresh': str(refresh),
        'access_expira_en': datetime_from_epoch(access['exp']),
        'refresh_expira_en': datetime_from_epoch(refresh['exp']),
    }, status=status.HTTP_200_OK)

    # Cookies persistentes (max_age): la sesión sobrevive al cerrar el navegador
    set_cookie_access(response, access)
    set_cookie_refresh(response, refresh)
    return response


@extend_schema(
    tags=['auth'],
    request=inline_serializer('RefreshRequest', {
        'refresh': serializers.CharField(required=False, help_text='Opcional si se envía la cookie refresh_token'),
    }),
    responses={
        200: inline_serializer('RefreshResponse', {
            'mensaje': serializers.CharField(),
            'access': serializers.CharField(),
            'expira_en': serializers.DateTimeField(),
        }),
        401: ErrorSerializer,
    },
)
@api_view(['POST'])
@authentication_classes([])
@permission_classes([AllowAny])
def api_refresh(request):
    """Recibe el Refresh Token (body o cookie). Si es válido emite un Access Token nuevo; si venció o fue revocado, responde 401."""
    raw_refresh = request.data.get('refresh') or request.COOKIES.get('refresh_token')
    if not raw_refresh:
        return Response({'error': 'Falta refresh token.'}, status=status.HTTP_401_UNAUTHORIZED)

    try:
        _, access = renovar_access(raw_refresh)
    except AuthenticationFailed as e:
        return Response({'error': str(e.detail)}, status=status.HTTP_401_UNAUTHORIZED)

    response = Response({'mensaje': 'Access token renovado', 'access': str(access), 'expira_en': datetime_from_epoch(access['exp'])})
    set_cookie_access(response, access)
    return response


@extend_schema(tags=['auth'], request=None, responses={200: MensajeSerializer})
@api_view(['POST'])
@authentication_classes([])
@permission_classes([AllowAny])
def api_logout(request):
    """Cierra la sesión: manda TODOS los tokens activos del usuario a la lista negra y borra las cookies.
    Funciona aunque el access ya haya vencido (identifica la sesión por access o refresh)."""
    candidatos = [obtener_access(request), request.data.get('refresh'), request.COOKIES.get('refresh_token')]
    hashes = [hashear_token(t) for t in candidatos if t]
    token_obj = TokenActivo.objects.filter(token_hash__in=hashes).select_related('user').first()
    if token_obj:
        revocar_sesion(token_obj.user)

    response = Response({'mensaje': 'Sesión cerrada. Access y Refresh tokens enviados a la lista negra.'})
    response.delete_cookie('access_token', path='/', samesite='Lax')
    response.delete_cookie('refresh_token', path='/', samesite='Lax')
    return response


# ==========================================
# 3. API REST DE JUGADORES (requiere Access Token)
# ==========================================
@extend_schema(methods=['GET'], tags=['jugadores'], responses={200: JugadorSerializer(many=True), 401: ErrorSerializer})
@extend_schema(methods=['POST'], tags=['jugadores'], request=JugadorSerializer,
               responses={201: JugadorSerializer, 400: dict, 401: ErrorSerializer})
@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated])
def gestion_jugadores(request):
    """GET: lista todos los jugadores. POST: crea un jugador."""
    if request.method == 'GET':
        jugadores = Jugador.objects.all()
        serializer = JugadorSerializer(jugadores, many=True)
        return Response(serializer.data)

    serializer = JugadorSerializer(data=request.data)
    if serializer.is_valid():
        serializer.save()
        return Response(serializer.data, status=status.HTTP_201_CREATED)
    return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


@extend_schema(methods=['GET'], tags=['jugadores'], responses={200: JugadorSerializer, 401: ErrorSerializer, 404: ErrorSerializer})
@extend_schema(methods=['PUT'], tags=['jugadores'], request=JugadorSerializer,
               responses={200: JugadorSerializer, 400: dict, 401: ErrorSerializer, 404: ErrorSerializer})
@extend_schema(methods=['DELETE'], tags=['jugadores'], responses={200: MensajeSerializer, 401: ErrorSerializer, 404: ErrorSerializer})
@api_view(['GET', 'PUT', 'DELETE'])
@permission_classes([IsAuthenticated])
def detalle_jugador(request, pk):
    """GET: consulta un jugador por ID. PUT: lo actualiza. DELETE: lo elimina."""
    try:
        jugador = Jugador.objects.get(pk=pk)
    except Jugador.DoesNotExist:
        return Response({'error': 'Jugador no encontrado.'}, status=status.HTTP_404_NOT_FOUND)

    if request.method == 'GET':
        return Response(JugadorSerializer(jugador).data)

    if request.method == 'PUT':
        serializer = JugadorSerializer(jugador, data=request.data)
        if serializer.is_valid():
            serializer.save()
            return Response(serializer.data)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    nombre = jugador.nombre
    jugador.delete()
    return Response({'mensaje': f"Jugador '{nombre}' eliminado con éxito."}, status=status.HTTP_200_OK)
