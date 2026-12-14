package controller

import (
	"context"
	"time"

	"github.com/kataras/iris/v12"
	"github.com/nathan77886/connkit/internal/colab"
	"github.com/nathan77886/connkit/internal/store"
)

func (a *API) Colab(action string) iris.Handler {
	return func(ctx iris.Context) {
		ctx.Header("Cache-Control", "no-store")
		c, cancel := context.WithTimeout(ctx.Request().Context(), 40*time.Second)
		defer cancel()
		id := ctx.Params().GetUintDefault("id", 0)
		svc := colab.Service{Store: a.s}
		var out any
		var err error
		switch action {
		case "status":
			out, err = svc.Status(c, id)
		case "start":
			out, err = svc.Start(c, id, store.Digest(bearer(ctx)))
		case "exchange":
			var in struct{ State, Code string }
			if ctx.ReadJSON(&in) != nil {
				fail(ctx, 400, "Google verification code and state required")
				return
			}
			err = svc.Exchange(c, id, store.Digest(bearer(ctx)), in.State, in.Code)
		case "import":
			var adc colab.ADC
			if ctx.ReadJSON(&adc) != nil {
				fail(ctx, 400, "authorized_user JSON required")
				return
			}
			err = svc.Import(c, id, adc)
		case "clear":
			err = svc.Clear(c, id)
		default:
			fail(ctx, 404, "unknown Colab action")
			return
		}
		if err != nil {
			fail(ctx, 400, err.Error())
			return
		}
		respond(ctx, out)
	}
}
