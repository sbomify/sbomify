"""Render a Markdown draft the way the page will, for c-forms.markdown-editor."""

from __future__ import annotations

from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.views import View

from sbomify.apps.core.markdown_limits import NOTE_TOO_LONG, note_too_long


class MarkdownPreviewView(LoginRequiredMixin, View):
    """POST the text under the name ``field`` gives; get back the rendered fragment.

    Nothing is stored and nothing is read but the posted text, so signing in
    is the only gate. The fragment goes through the same component the
    timeline renders with, which escapes it exactly once.
    """

    def post(self, request: HttpRequest) -> HttpResponse:
        field = request.POST.get("field") or "text"
        text = request.POST.get(field) or ""
        if note_too_long(text):
            return render(request, "core/components/markdown_preview.html.j2", {"error": NOTE_TOO_LONG})
        return render(request, "core/components/markdown_preview.html.j2", {"text": text.strip()})
