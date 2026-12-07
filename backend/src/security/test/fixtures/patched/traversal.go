package main
import ("net/http"; "os"; "io"; "path/filepath")
func h(w http.ResponseWriter, r *http.Request) {
	f := filepath.Base(r.URL.Query().Get("file"))               // basename
	data, _ := os.ReadFile("/srv/files/" + f)
	io.WriteString(w, string(data))
}
