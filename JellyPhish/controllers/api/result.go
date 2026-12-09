package api

import (
	"encoding/json"
	"net/http"
	"net/url"

	ctx "github.com/gophish/gophish/context"
	log "github.com/gophish/gophish/logger"
	"github.com/gophish/gophish/models"
	"github.com/gorilla/mux"
	"github.com/jinzhu/gorm"
)

// resultReport is the body an external proxy (Evilginx AiTM) sends when it
// reports an event for a recipient.
type resultReport struct {
	Address   string `json:"address"`
	UserAgent string `json:"user_agent"`
}

// ReportResult records an open/click/submit event for a result id reported by an
// external AiTM proxy (Evilginx), so proxy activity flows into the campaign
// timeline exactly like the phishing server's own event handling. Evilginx calls
// POST /api/results/{rid}/{open|click|submit} with {"address","user_agent"}.
func (as *Server) ReportResult(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	rid := vars["rid"]
	action := vars["action"]

	var body resultReport
	if r.Body != nil {
		// An empty or malformed body is tolerated; only address/user_agent matter.
		json.NewDecoder(r.Body).Decode(&body)
	}

	rs, err := models.GetResult(rid)
	if err == gorm.ErrRecordNotFound {
		JSONResponse(w, models.Response{Success: false, Message: "Result not found"}, http.StatusNotFound)
		return
	} else if err != nil {
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	// Only allow reporting against the authenticated user's own results.
	if uid, ok := ctx.Get(r, "user_id").(int64); ok && rs.UserId != uid {
		JSONResponse(w, models.Response{Success: false, Message: "Result not found"}, http.StatusNotFound)
		return
	}

	details := models.EventDetails{
		Payload: url.Values{},
		Browser: map[string]string{
			"address":    body.Address,
			"user-agent": body.UserAgent,
		},
	}

	switch action {
	case "open":
		err = rs.HandleEmailOpened(details)
	case "click":
		err = rs.HandleClickedLink(details)
	case "submit":
		err = rs.HandleFormSubmit(details)
	default:
		JSONResponse(w, models.Response{Success: false, Message: "Unknown result action"}, http.StatusBadRequest)
		return
	}
	if err != nil {
		log.Error(err)
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	JSONResponse(w, models.Response{Success: true, Message: "Result updated"}, http.StatusOK)
}
