from functools import wraps

from django.shortcuts import redirect
from rest_framework.exceptions import AuthenticationFailed

from .authentication import resolver_sesion, set_cookie_access


def login_requerido(vista):
    """
    Wrapper para vistas HTML: solo deja pasar si hay una sesión válida.
    - Access token vigente -> muestra la vista.
    - Access vencido pero refresh vigente -> renueva el access (sesión persistente) y muestra la vista.
    - Sin sesión válida -> redirige al login.
    """
    @wraps(vista)
    def wrapper(request, *args, **kwargs):
        try:
            user, nuevo_access = resolver_sesion(request)
        except AuthenticationFailed:
            return redirect('front_login')

        request.user = user
        response = vista(request, *args, **kwargs)
        if nuevo_access:
            set_cookie_access(response, nuevo_access)
        return response
    return wrapper
