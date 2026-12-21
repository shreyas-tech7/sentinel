import pickle
from django.http import JsonResponse

def import_survey(request):
    payload = request.POST.get("payload")
    report = pickle.loads(payload)
    return JsonResponse({"report": report})
