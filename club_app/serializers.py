import re
from rest_framework import serializers
from .models import Jugador

class JugadorSerializer(serializers.ModelSerializer):
    nombre = serializers.CharField(
        max_length=15,
        error_messages={'max_length': 'El nombre no puede superar los 15 caracteres.'}
    )
    posicion = serializers.CharField(
        max_length=15,
        error_messages={'max_length': 'La posición no puede superar los 15 caracteres.'}
    )
    dorsal = serializers.IntegerField(
        min_value=1,
        max_value=99,
        error_messages={
            'min_value': 'El dorsal debe ser al menos 1.',
            'max_value': 'El dorsal no puede ser mayor a 99.'
        }
    )

    class Meta:
        model = Jugador
        fields = ['id', 'nombre', 'dorsal', 'posicion', 'activo']

    def validate_nombre(self, value):
        if re.search(r'\d', value):
            raise serializers.ValidationError('El nombre no puede contener números.')
        return value

    def validate_posicion(self, value):
        if re.search(r'\d', value):
            raise serializers.ValidationError('La posición no puede contener números.')
        return value