.DEFAULT_GOAL := images-help

IMAGE_REPO_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
DOCKER ?= docker
REGISTRY ?= ghcr.io/your-account
TAG ?= latest
PLATFORM ?= linux/amd64
API_IMAGE ?= $(REGISTRY)/cloud-api
IMAGE_ARGS ?=

.PHONY: images-help images-build images-push

images-help:
	@printf '%s\n' \
	  'make images-build  Build and load the cloud API image locally' \
	  'make images-push   Build and push the cloud API image' \
	  'Defaults: REGISTRY=ghcr.io/your-account TAG=latest PLATFORM=linux/amd64' \
	  'Example: make images-push TAG=oidc-v1 IMAGE_ARGS="--pull"' \
	  'Preview: make -n images-push' \
	  'Push requires docker login ghcr.io. Local --load builds need a single PLATFORM.'

images-build:
	$(DOCKER) buildx build --platform "$(PLATFORM)" \
	  --file "$(IMAGE_REPO_DIR)/Dockerfile" \
	  --tag "$(API_IMAGE):$(TAG)" $(IMAGE_ARGS) \
	  --load "$(IMAGE_REPO_DIR)"

images-push:
	$(DOCKER) buildx build --platform "$(PLATFORM)" \
	  --file "$(IMAGE_REPO_DIR)/Dockerfile" \
	  --tag "$(API_IMAGE):$(TAG)" $(IMAGE_ARGS) \
	  --push "$(IMAGE_REPO_DIR)"
