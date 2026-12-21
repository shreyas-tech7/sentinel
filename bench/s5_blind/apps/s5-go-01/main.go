package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"

	_ "github.com/lib/pq"
)

var db *sql.DB

type train struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

func trainsHandler(w http.ResponseWriter, r *http.Request) {
	line := r.URL.Query().Get("line")
	query := fmt.Sprintf("SELECT id, name FROM trains WHERE line = '%s'", line)
	rows, err := db.Query(query)
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	items := make([]train, 0)
	for rows.Next() {
		var t train
		if err := rows.Scan(&t.ID, &t.Name); err != nil {
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		items = append(items, t)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(items)
}
