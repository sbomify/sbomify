"""The queryset for tables whose rows are written once and never changed."""

from __future__ import annotations

from typing import Any

from django.core.exceptions import ValidationError
from django.db import models
from django.utils.text import capfirst


class AppendOnlyQuerySet[M: models.Model](models.QuerySet[M]):
    """Refuses the bulk paths that skip a model's ``save`` and ``delete``.

    ``QuerySet.update()`` and ``QuerySet.delete()`` never call model methods, so
    a model that guards only its instance methods stays editable through the
    ORM. Cascades from a parent row still work: Django's collector deletes
    through the model's base manager, not through this queryset.
    """

    def update(self, **kwargs: Any) -> int:
        raise ValidationError(self._refusal())

    def delete(self, *args: Any, **kwargs: Any) -> Any:
        raise ValidationError(self._refusal())

    def _refusal(self) -> str:
        return f"{capfirst(self.model._meta.verbose_name_plural)} are append-only."
