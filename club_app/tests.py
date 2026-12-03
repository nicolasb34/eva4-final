from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from .models import Jugador, TokenActivo, TokenListaNegra


class AuthJWTTests(TestCase):
    def setUp(self):
        User.objects.create_user('profe', password='clave1234')
        self.api = APIClient()

    def login(self):
        r = self.api.post('/api/login/', {'username': 'profe', 'password': 'clave1234'}, format='json')
        self.assertEqual(r.status_code, 200)
        return r.data

    def test_login_devuelve_jwt_y_registra_sesion(self):
        data = self.login()
        self.assertEqual(data['access'].count('.'), 2)  # formato JWT header.payload.firma
        self.assertEqual(TokenActivo.objects.count(), 2)
        self.assertEqual(self.api.post('/api/login/', {'username': 'profe', 'password': 'mala'}, format='json').status_code, 401)

    def test_bearer_ausente_invalido_y_valido(self):
        access = self.login()['access']
        anon = APIClient()
        self.assertEqual(anon.get('/api/jugadores/').status_code, 401)
        anon.credentials(HTTP_AUTHORIZATION='Bearer basura')
        self.assertEqual(anon.get('/api/jugadores/').status_code, 401)
        anon.credentials(HTTP_AUTHORIZATION=f'Bearer {access}')
        self.assertEqual(anon.get('/api/jugadores/').status_code, 200)

    def test_access_vencido_se_renueva_con_refresh(self):
        data = self.login()
        anon = APIClient()
        anon.credentials(HTTP_AUTHORIZATION=f"Bearer {data['access']}")
        with mock.patch('django.utils.timezone.now', return_value=timezone.now() + timedelta(minutes=20)), \
             mock.patch('rest_framework_simplejwt.tokens.aware_utcnow', return_value=timezone.now() + timedelta(minutes=20)):
            self.assertEqual(anon.get('/api/jugadores/').status_code, 401)
            self.assertTrue(TokenListaNegra.objects.filter(tipo='access', motivo='expirado').exists())
            r = APIClient().post('/api/refresh/', {'refresh': data['refresh']}, format='json')
            self.assertEqual(r.status_code, 200)

    def test_logout_revoca_tokens(self):
        data = self.login()
        self.api.post('/api/logout/')
        self.assertEqual(TokenActivo.objects.count(), 0)
        anon = APIClient()
        anon.credentials(HTTP_AUTHORIZATION=f"Bearer {data['access']}")
        self.assertEqual(anon.get('/api/jugadores/').status_code, 401)
        self.assertEqual(APIClient().post('/api/refresh/', {'refresh': data['refresh']}, format='json').status_code, 401)

    def test_decorador_protege_vistas_html(self):
        self.assertRedirects(self.client.get('/'), '/login/', fetch_redirect_response=False)
        self.assertRedirects(self.client.get('/crear/'), '/login/', fetch_redirect_response=False)
        self.client.post('/api/login/', {'username': 'profe', 'password': 'clave1234'}, content_type='application/json')
        self.assertEqual(self.client.get('/').status_code, 200)
        # Sesión persistente: sin cookie access (navegador cerrado), el refresh la recupera
        del self.client.cookies['access_token']
        self.assertEqual(self.client.get('/crear/').status_code, 200)
        self.assertRedirects(self.client.get('/login/'), '/', fetch_redirect_response=False)

    def test_crud_y_validaciones(self):
        self.api.credentials(HTTP_AUTHORIZATION=f"Bearer {self.login()['access']}")
        r = self.api.post('/api/jugadores/', {'nombre': 'Messi', 'dorsal': 10, 'posicion': 'Delantero'}, format='json')
        self.assertEqual(r.status_code, 201)
        pk = r.data['id']
        self.assertEqual(self.api.post('/api/jugadores/', {'nombre': 'R2D2', 'dorsal': 150, 'posicion': 'X'}, format='json').status_code, 400)
        self.assertEqual(self.api.get(f'/api/jugadores/{pk}/').data['nombre'], 'Messi')
        r = self.api.put(f'/api/jugadores/{pk}/', {'nombre': 'Lionel', 'dorsal': 30, 'posicion': 'Delantero'}, format='json')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.api.delete(f'/api/jugadores/{pk}/').status_code, 200)
        self.assertFalse(Jugador.objects.exists())
        self.assertEqual(self.api.get(f'/api/jugadores/{pk}/').status_code, 404)
