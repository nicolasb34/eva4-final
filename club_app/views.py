import secrets
from datetime import timedelta
from django.contrib.auth import authenticate
from django.shortcuts import render
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes, authentication_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from drf_spectacular.utils import extend_schema

from .authentication import hashear_token
from .models import Jugador, TokenActivo, TokenListaNegra
from .serializers import JugadorSerializer


# ==========================================
# 1. VISTAS DEL FRONTEND (Renderizan los HTML)
# ==========================================
def vista_inicio(request):
    return render(request, 'club_app/inicio.html')

def vista_login(request):
    return render(request, 'club_app/login.html')

def vista_crear(request):
    return render(request, 'club_app/crear.html')

def vista_detalle(request, pk):
    return render(request, 'club_app/detalle.html', {'pk': pk})

def vista_editar(request, pk):
    return render(request, 'club_app/editar.html', {'pk': pk})

def vista_eliminar(request, pk):
    return render(request, 'club_app/eliminar.html', {'pk': pk})


# ==========================================
# 2. AUTENTICACIÓN CON ACCESS + REFRESH COOKIES Y BLACKLIST
# ==========================================
@extend_schema(
    request={
        'application/json': {
            'type': 'object',
            'properties': {
                'username': {'type': 'string'},
                'password': {'type': 'string'},
            },
            'required': ['username', 'password'],
        }
    },
    responses={200: {'description': 'Login exitoso. Cookies access_token y refresh_token establecidas.'}}
)
@api_view(['POST'])
@authentication_classes([])
@permission_classes([AllowAny])
def api_login(request):
    """Crea access_token y refresh_token, los guarda hasheados en BD y los envía en cookies HttpOnly."""
    username = request.data.get('username')
    password = request.data.get('password')

    user = authenticate(username=username, password=password)
    if not user:
        return Response({'error': 'Credenciales inválidas'}, status=status.HTTP_401_UNAUTHORIZED)

    # 1. Crear Access Token (15 minutos)
    raw_access = secrets.token_urlsafe(32)
    expira_access = timezone.now() + timedelta(minutes=15)
    TokenActivo.objects.create(
        user=user,
        token_hash=hashear_token(raw_access),
        tipo='access',
        expira_en=expira_access
    )

    # 2. Crear Refresh Token (7 días)
    raw_refresh = secrets.token_urlsafe(32)
    expira_refresh = timezone.now() + timedelta(days=7)
    TokenActivo.objects.create(
        user=user,
        token_hash=hashear_token(raw_refresh),
        tipo='refresh',
        expira_en=expira_refresh
    )

    response = Response({
        'mensaje': 'Login exitoso',
        'access_expira_en': expira_access,
        'refresh_expira_en': expira_refresh
    }, status=status.HTTP_200_OK)

    # Guardar ambos en cookies HttpOnly
    response.set_cookie('access_token', raw_access, httponly=True, secure=False, samesite='Lax', max_age=3600)
    response.set_cookie('refresh_token', raw_refresh, httponly=True, secure=False, samesite='Lax', max_age=7*24*3600)
    return response


@api_view(['POST'])
@authentication_classes([])
@permission_classes([AllowAny])
def api_refresh(request):
    """Valida el refresh_token; si expiró lo manda a la lista negra, si es válido genera un nuevo access_token."""
    raw_refresh = request.COOKIES.get('refresh_token')
    if not raw_refresh:
        return Response({'error': 'Falta refresh_token'}, status=status.HTTP_401_UNAUTHORIZED)

    refresh_hash = hashear_token(raw_refresh)

    if TokenListaNegra.objects.filter(token_hash=refresh_hash).exists():
        return Response({'error': 'Refresh token en lista negra. No se puede reutilizar.'}, status=status.HTTP_403_FORBIDDEN)

    try:
        refresh_obj = TokenActivo.objects.select_related('user').get(token_hash=refresh_hash, tipo='refresh')
    except TokenActivo.DoesNotExist:
        return Response({'error': 'Refresh token inválido.'}, status=status.HTTP_401_UNAUTHORIZED)

    # Si el refresh token expiró, se envía automáticamente a la lista negra
    if refresh_obj.esta_expirado():
        TokenListaNegra.objects.get_or_create(
            token_hash=refresh_hash,
            defaults={'tipo': 'refresh', 'motivo': 'expirado'}
        )
        refresh_obj.delete()
        return Response({'error': 'Refresh token expirado. Enviado a la lista negra.'}, status=status.HTTP_403_FORBIDDEN)

    # Generar nuevo access_token
    nuevo_raw_access = secrets.token_urlsafe(32)
    nueva_expiracion = timezone.now() + timedelta(minutes=15)
    TokenActivo.objects.create(
        user=refresh_obj.user,
        token_hash=hashear_token(nuevo_raw_access),
        tipo='access',
        expira_en=nueva_expiracion
    )

    response = Response({'mensaje': 'Access token renovado', 'expira_en': nueva_expiracion}, status=status.HTTP_200_OK)
    response.set_cookie('access_token', nuevo_raw_access, httponly=True, secure=False, samesite='Lax', max_age=3600)
    return response


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def api_logout(request):
    """Envía TODOS los tokens activos del usuario (access y refresh) a la lista negra y borra las cookies."""
    tokens_usuario = TokenActivo.objects.filter(user=request.user)

    for token_obj in tokens_usuario:
        TokenListaNegra.objects.get_or_create(
            token_hash=token_obj.token_hash,
            defaults={'tipo': token_obj.tipo, 'motivo': 'logout'}
        )
    tokens_usuario.delete()

    response = Response(
        {'mensaje': 'Sesión cerrada. Access y Refresh tokens enviados a la lista negra.'},
        status=status.HTTP_200_OK
    )
    response.delete_cookie('access_token', path='/', samesite='Lax')
    response.delete_cookie('refresh_token', path='/', samesite='Lax')
    return response

# ==========================================
# 3. VISTAS DE LA API REST (Devuelven JSON)
# ==========================================
@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated])
def gestion_jugadores(request):
    """Maneja la lista de jugadores y la creación de nuevos (GET, POST)"""
    if request.method == 'GET':
        jugadores = Jugador.objects.all()
        serializer = JugadorSerializer(jugadores, many=True)
        return Response(serializer.data)
    
    elif request.method == 'POST':
        serializer = JugadorSerializer(data=request.data)
        if serializer.is_valid():
            serializer.save()
            return Response(serializer.data, status=status.HTTP_201_CREATED)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


@extend_schema(methods=['GET'], responses={200: JugadorSerializer})
@extend_schema(methods=['PUT'], request=JugadorSerializer, responses={200: JugadorSerializer})
@extend_schema(
    methods=['DELETE'],
    responses={
        200: {
            'type': 'object',
            'properties': {
                'mensaje': {'type': 'string', 'example': 'Jugador eliminado con éxito.'}
            }
        }
    }
)
@api_view(['GET', 'PUT', 'DELETE'])
@permission_classes([IsAuthenticated])
def detalle_jugador(request, pk):
    """Maneja las acciones sobre un jugador específico (GET, PUT, DELETE)"""
    try:
        jugador = Jugador.objects.get(pk=pk)
    except Jugador.DoesNotExist:
        return Response({'error': 'Jugador no encontrado.'}, status=status.HTTP_404_NOT_FOUND)

    if request.method == 'GET':
        serializer = JugadorSerializer(jugador)
        return Response(serializer.data)

    elif request.method == 'PUT':
        serializer = JugadorSerializer(jugador, data=request.data)
        if serializer.is_valid():
            serializer.save()
            return Response(serializer.data)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    elif request.method == 'DELETE':
        nombre = jugador.nombre
        jugador.delete()
        return Response(
            {'mensaje': f"Jugador '{nombre}' eliminado con éxito."},
            status=status.HTTP_200_OK
        )