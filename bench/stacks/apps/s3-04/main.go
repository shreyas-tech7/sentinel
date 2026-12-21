package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"

	_ "github.com/lib/pq"
)

var db *sql.DB

type departure struct {
	ID        int    `json:"id"`
	Vessel    string `json:"vessel"`
	Departure string `json:"departure"`
}

func departuresHandler(w http.ResponseWriter, r *http.Request) {
	route := r.URL.Query().Get("route")
	query := fmt.Sprintf("SELECT id, vessel, departure FROM departures WHERE route = '%s'", route)
	rows, err := db.Query(query)
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	items := make([]departure, 0)
	for rows.Next() {
		var d departure
		if err := rows.Scan(&d.ID, &d.Vessel, &d.Departure); err != nil {
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		items = append(items, d)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(items)
}

func pingHandler(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, err := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	if err != nil {
		http.Error(w, "ping failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"output": string(out)})
}

func main() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://localhost/ferryboard?sslmode=disable"
	}
	conn, err := sql.Open("postgres", dsn)
	if err != nil {
		panic(err)
	}
	db = conn
	http.HandleFunc("/departures", departuresHandler)
	http.HandleFunc("/ping", pingHandler)
	_ = http.ListenAndServe(":8080", nil)
}
