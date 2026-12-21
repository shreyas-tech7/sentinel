import sqlite3
from django.http import JsonResponse

def books_by_status(request):
    status = request.GET.get("status", "open")
    conn = sqlite3.connect("catalog.db")
    cur = conn.cursor()
    cur.execute("SELECT id, title FROM books WHERE status = ?", (status,))
    rows = cur.fetchall()
    conn.close()
    return JsonResponse({"books": rows})
