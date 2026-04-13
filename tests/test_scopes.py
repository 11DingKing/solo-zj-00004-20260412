import pytest
from django.test import RequestFactory
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView
from test_project.heroes.models import Hero, HeroAPIKey
from test_project.heroes.permissions import HasHeroAPIKey

from rest_framework_api_key.models import APIKey

pytestmark = pytest.mark.django_db


class ReadAPIView(APIView):
    permission_classes = [HasHeroAPIKey]
    api_key_scopes = {"get": ["read"]}

    def get(self, request: Request) -> Response:
        return Response()


class WriteAPIView(APIView):
    permission_classes = [HasHeroAPIKey]
    api_key_scopes = {"post": ["write"]}

    def post(self, request: Request) -> Response:
        return Response()


class DeleteAPIView(APIView):
    permission_classes = [HasHeroAPIKey]
    api_key_scopes = {"delete": ["delete"]}

    def delete(self, request: Request) -> Response:
        return Response()


class MultiScopeAPIView(APIView):
    permission_classes = [HasHeroAPIKey]
    api_key_scopes = {
        "get": ["read"],
        "post": ["write"],
    }

    def get(self, request: Request) -> Response:
        return Response()

    def post(self, request: Request) -> Response:
        return Response()


class TestScopes:
    def test_empty_scopes_full_access(self, rf: RequestFactory) -> None:
        hero = Hero.objects.create()
        _, key = HeroAPIKey.objects.create_key(name="test", hero=hero, scopes="")
        authorization = f"Api-Key {key}"

        view = ReadAPIView.as_view()
        request = rf.get("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 200

        view = WriteAPIView.as_view()
        request = rf.post("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 200

    def test_read_scope_granted_for_get(self, rf: RequestFactory) -> None:
        hero = Hero.objects.create()
        _, key = HeroAPIKey.objects.create_key(name="test", hero=hero, scopes="read")
        authorization = f"Api-Key {key}"

        view = ReadAPIView.as_view()
        request = rf.get("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 200

    def test_read_scope_denied_for_post(self, rf: RequestFactory) -> None:
        hero = Hero.objects.create()
        _, key = HeroAPIKey.objects.create_key(name="test", hero=hero, scopes="read")
        authorization = f"Api-Key {key}"

        view = WriteAPIView.as_view()
        request = rf.post("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 403

    def test_write_scope_granted_for_post(self, rf: RequestFactory) -> None:
        hero = Hero.objects.create()
        _, key = HeroAPIKey.objects.create_key(name="test", hero=hero, scopes="write")
        authorization = f"Api-Key {key}"

        view = WriteAPIView.as_view()
        request = rf.post("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 200

    def test_write_scope_denied_for_get(self, rf: RequestFactory) -> None:
        hero = Hero.objects.create()
        _, key = HeroAPIKey.objects.create_key(name="test", hero=hero, scopes="write")
        authorization = f"Api-Key {key}"

        view = ReadAPIView.as_view()
        request = rf.get("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 403

    def test_delete_scope_granted_for_delete(self, rf: RequestFactory) -> None:
        hero = Hero.objects.create()
        _, key = HeroAPIKey.objects.create_key(name="test", hero=hero, scopes="delete")
        authorization = f"Api-Key {key}"

        view = DeleteAPIView.as_view()
        request = rf.delete("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 200

    def test_multiple_scopes(self, rf: RequestFactory) -> None:
        hero = Hero.objects.create()
        _, key = HeroAPIKey.objects.create_key(name="test", hero=hero, scopes="read,write")
        authorization = f"Api-Key {key}"

        view = MultiScopeAPIView.as_view()
        request = rf.get("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 200

        request = rf.post("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 200

    def test_partial_scopes_denied(self, rf: RequestFactory) -> None:
        hero = Hero.objects.create()
        _, key = HeroAPIKey.objects.create_key(name="test", hero=hero, scopes="read")
        authorization = f"Api-Key {key}"

        view = MultiScopeAPIView.as_view()
        request = rf.get("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 200

        request = rf.post("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 403

    def test_no_scopes_on_view_always_granted(self, rf: RequestFactory) -> None:
        hero = Hero.objects.create()
        _, key = HeroAPIKey.objects.create_key(name="test", hero=hero, scopes="read")
        authorization = f"Api-Key {key}"

        from test_project.project.views import ProtectedAPIView

        view = ProtectedAPIView.as_view()
        request = rf.get("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 200

    def test_non_hero_api_key_denied(self, rf: RequestFactory) -> None:
        _, key = APIKey.objects.create_key(name="test", scopes="read")
        authorization = f"Api-Key {key}"

        view = ReadAPIView.as_view()
        request = rf.get("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 403

    def test_retired_hero_denied(self, rf: RequestFactory) -> None:
        hero = Hero.objects.create(retired=True)
        _, key = HeroAPIKey.objects.create_key(name="test", hero=hero, scopes="read")
        authorization = f"Api-Key {key}"

        view = ReadAPIView.as_view()
        request = rf.get("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 403

    def test_revoked_key_denied(self, rf: RequestFactory) -> None:
        hero = Hero.objects.create()
        _, key = HeroAPIKey.objects.create_key(name="test", hero=hero, scopes="read", revoked=True)
        authorization = f"Api-Key {key}"

        view = ReadAPIView.as_view()
        request = rf.get("/test/", HTTP_AUTHORIZATION=authorization)
        response = view(request)
        assert response.status_code == 403
