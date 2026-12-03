# EVA04 – API Club (Django + JWT + MySQL)

## Levantar
1. XAMPP con MySQL encendido y una base `club_bd` (usuario `root`, sin clave; ver `config/settings.py`).
2. Instalar y migrar:
   ```bash
   python -m venv venv
   venv\Scripts\activate          # Windows  (Mac/Linux: source venv/bin/activate)
   pip install -r requirements.txt
   python manage.py migrate
   python manage.py createsuperuser
   python manage.py runserver
   ```
3. Web: http://127.0.0.1:8000 · Swagger: http://127.0.0.1:8000/api/docs/
4. Tests: `python manage.py test club_app`

## Cómo funciona (para la defensa)
| Requisito | Dónde |
|---|---|
| JWT Access (15 min) + Refresh (7 días) con `simplejwt` | `club_app/authentication.py` → `emitir_tokens`, `renovar_access` |
| Uso del Access Token: header `Authorization: Bearer <access>` o cookie `access_token` | `JWTAuthentication` |
| Tokens ausentes / inválidos / vencidos → 401 | `_validar` (firma + expiración + lista negra + tabla de sesiones) |
| Tabla de sesiones: `TokenActivo` (usuario, hash del token, tipo, expiración); revocados en `TokenListaNegra` | `club_app/models.py` |
| Sesión persistente: cookies con `max_age`; si el access venció, el refresh lo renueva solo | `resolver_sesion` |
| Logout / revocación: todos los tokens del usuario a la lista negra | `api_logout` → `revocar_sesion` |
| Decorador wrapper con `functools.wraps` que protege las vistas HTML y redirige al login | `club_app/decorators.py` → `login_requerido` |
| Validaciones (dorsal 1–99, sin números en nombre/posición, largo máx.) | `club_app/serializers.py` |
| CRUD API: GET / POST / PUT / DELETE | `club_app/views.py` |

## Postman
Importar `postman/EVA04_API_Club.postman_collection.json`. Ejecutar **Login** primero: guarda `access_token` y `refresh_token` en variables de la colección, y todas las requests usan **Bearer Token** = `{{access_token}}`. Cambiar las variables `username`/`password` por el usuario creado con `createsuperuser`.

En Swagger: ejecutar `/api/login/`, copiar `access` y pegarlo en **Authorize → jwtAuth**.
