_default:
    just --list

scan image="python:3.4-alpine":
    trivy image {{ image }}
