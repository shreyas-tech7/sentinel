import json
from django.http import JsonResponse

def import_survey(request):
    report = json.loads(request.POST.get("payload", "{}"))
    return JsonResponse({"report": report})
