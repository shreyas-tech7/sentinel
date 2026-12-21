package main

import (
	"encoding/json"
	"net/http"
	"os/exec"
)

func safeDeparturesHandler(w http.ResponseWriter, r *http.Request) {
	route := r.URL.Query().Get("route")
	rows, err := db.Query("SELECT id, vessel, departure FROM departures WHERE route = $1", route)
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

func safePingHandler(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, err := exec.Command("ping", "-c", "1", host).Output()
	if err != nil {
		http.Error(w, "ping failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"output": string(out)})
}
