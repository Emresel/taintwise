from rest_framework import serializers

from .models import Document


class DocumentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Document
        fields = ["id", "title", "body_html", "updated"]
        read_only_fields = ["id", "updated"]

    def create(self, validated_data):
        request = self.context["request"]
        return Document.objects.create(workspace=request.membership.workspace, owner=request.user, **validated_data)
