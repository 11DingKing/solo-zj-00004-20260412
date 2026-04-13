from rest_framework import status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from test_project.heroes.models import Hero
from test_project.heroes.permissions import HasHeroAPIKey


class PublicAPIView(APIView):
    def get(self, request: Request) -> Response:
        return Response({"message": "Hello, world!"})


class ProtectedAPIView(APIView):
    permission_classes = [HasHeroAPIKey]

    def get(self, request: Request) -> Response:
        return Response({"message": "Hello, world!"})


class ProtectedObjectAPIView(APIView):
    permission_classes = [HasHeroAPIKey]

    def get(self, request: Request) -> Response:
        self.check_object_permissions(request, object())
        return Response({"message": "Hello, world!"})


class HeroesAPIView(APIView):
    permission_classes = [HasHeroAPIKey]
    api_key_scopes = {
        "get": ["read"],
        "post": ["write"],
        "delete": ["delete"],
    }

    def get(self, request: Request) -> Response:
        heroes = Hero.objects.all()
        return Response({
            "heroes": [
                {"id": hero.id, "name": hero.name, "retired": hero.retired}
                for hero in heroes
            ]
        })

    def post(self, request: Request) -> Response:
        name = request.data.get("name", "")
        if not name:
            return Response(
                {"error": "Name is required"},
                status=status.HTTP_400_BAD_REQUEST
            )
        hero = Hero.objects.create(name=name)
        return Response(
            {"id": hero.id, "name": hero.name, "retired": hero.retired},
            status=status.HTTP_201_CREATED
        )

    def delete(self, request: Request, hero_id: int = None) -> Response:
        if hero_id is None:
            return Response(
                {"error": "Hero ID is required"},
                status=status.HTTP_400_BAD_REQUEST
            )
        try:
            hero = Hero.objects.get(id=hero_id)
            hero.delete()
            return Response(status=status.HTTP_204_NO_CONTENT)
        except Hero.DoesNotExist:
            return Response(
                {"error": "Hero not found"},
                status=status.HTTP_404_NOT_FOUND
            )
