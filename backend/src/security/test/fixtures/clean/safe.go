package main
import ("net/http"; "strconv"; "database/sql")
func h(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	id, _ := strconv.Atoi(r.URL.Query().Get("id"))
	db.Query("SELECT * FROM t WHERE id = $1", id)               // placeholder
}
