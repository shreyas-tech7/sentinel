package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
)

func berthsHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		berth := r.URL.Query().Get("berth")
		query := fmt.Sprintf("SELECT id, vessel FROM berths WHERE code = '%s'", berth)
		rows, err := db.Query(query)
		if err != nil {
			http.Error(w, "query failed", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		out := make([]map[string]any, 0)
		for rows.Next() {
			var id int
			var vessel string
			if err := rows.Scan(&id, &vessel); err != nil {
				http.Error(w, "read failed", http.StatusInternalServerError)
				return
			}
			out = append(out, map[string]any{"id": id, "vessel": vessel})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}
