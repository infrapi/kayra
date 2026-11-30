// Package httpapi centralises how every Kayra handler turns an error into
// an HTTP response, using infrapi/kut's RFC 9457 problem-detail payload.
package httpapi

import (
	"net/http"

	"github.com/gin-gonic/gin"

	kuterrors "github.com/infrapi/kut/pkg/errors"
)

// Fail writes err as the response body and aborts the gin context, so no
// further handler in the chain runs (middleware refusing a request included).
func Fail(c *gin.Context, err *kuterrors.Error) {
	c.Set(failureKey, err)
	c.Data(err.Code, kuterrors.MediaType, mustJSON(err))
	c.Abort()
}

// Write is Fail for a plain net/http handler (no gin context) — e.g.
// infrapi-cli's own loopback login listener, whose error responses a user
// sees in their browser just like any API error.
func Write(w http.ResponseWriter, err *kuterrors.Error) {
	w.Header().Set("Content-Type", kuterrors.MediaType)
	w.WriteHeader(err.Code)
	_, _ = w.Write(mustJSON(err))
}

func mustJSON(err *kuterrors.Error) []byte {
	data, marshalErr := err.MarshalJSON()
	if marshalErr != nil {
		// MarshalJSON on *Error never fails in practice (plain struct,
		// no cyclic or unsupported fields); fall back to the detail text.
		return []byte(`{"detail":"` + err.Message + `"}`)
	}
	return data
}

// failureKey keeps the error Fail answered in the gin context.
const failureKey = "httpapi.failure"

// Failure is the error Fail answered the request with, if it did: the
// audit's reason.
func Failure(c *gin.Context) (*kuterrors.Error, bool) {
	v, ok := c.Get(failureKey)
	if !ok {
		return nil, false
	}
	err, ok := v.(*kuterrors.Error)
	return err, ok
}
