FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /flenoq ./cmd/flenoq

FROM node:24-alpine AS mjml
WORKDIR /opt/flenoq-mjml
COPY mjml-compiler/package.json mjml-compiler/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY mjml-compiler/compile.cjs ./

FROM node:24-alpine
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 flenoq
COPY --from=build /flenoq /usr/local/bin/flenoq
COPY --from=mjml /opt/flenoq-mjml /opt/flenoq-mjml
USER 10001
ENTRYPOINT ["/usr/local/bin/flenoq"]
