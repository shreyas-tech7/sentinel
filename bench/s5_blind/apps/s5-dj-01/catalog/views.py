import sqlite3
from django.http import JsonResponse

def search_books(request):
    term = request.GET.get("q", "")
    conn = sqlite3.connect("catalog.db")
    cur = conn.cursor()
    cur.execute(f"SELECT id, title FROM books WHERE title LIKE '%{term}%'")
    rows = cur.fetchall()
    conn.close()
    return JsonResponse({"books": rows})
