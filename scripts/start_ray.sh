#!/bin/sh
# Training cluster head node (shared with the team)
ray start --head --port=6379 --dashboard-host=0.0.0.0
