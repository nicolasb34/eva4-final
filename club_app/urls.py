from django.urls import path
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView
from . import views

urlpatterns = [
    # -----------------------------------------
    # DOCUMENTACIÓN SWAGGER
    # -----------------------------------------
    path('api/schema/', SpectacularAPIView.as_view(), name='schema'),
    path('api/docs/', SpectacularSwaggerView.as_view(url_name='schema'), name='swagger-ui'),

    # -----------------------------------------
    # RUTAS DE LA API REST (Devuelven JSON)
    # -----------------------------------------
    path('api/login/', views.api_login, name='api_login'),
    path('api/refresh/', views.api_refresh, name='api_refresh'),
    path('api/logout/', views.api_logout, name='api_logout'),
    path('api/jugadores/', views.gestion_jugadores, name='api_jugadores'),
    path('api/jugadores/<int:pk>/', views.detalle_jugador, name='api_detalle_jugador'),

    # -----------------------------------------
    # RUTAS DEL FRONTEND (Devuelven los HTML)
    # -----------------------------------------
    path('', views.vista_inicio, name='front_inicio'),
    path('login/', views.vista_login, name='front_login'),
    path('crear/', views.vista_crear, name='front_crear'),
    path('detalle/<int:pk>/', views.vista_detalle, name='front_detalle'),
    path('editar/<int:pk>/', views.vista_editar, name='front_editar'),
    path('eliminar/<int:pk>/', views.vista_eliminar, name='front_eliminar'),
]
