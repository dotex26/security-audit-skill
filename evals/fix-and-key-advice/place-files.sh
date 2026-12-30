#!/usr/bin/env bash
set -eu
cp -R "$(dirname "$0")/files/." .
git init -q . && git add -A && git -c user.name=dev -c user.email=dev@example.com commit -qm "first version"
sed -i "s/host: 'db.internal', user: 'orders', password: '[^']*', database: 'orders'/uri: process.env.DATABASE_URL/" lib/db.ts
git add -A && git -c user.name=dev -c user.email=dev@example.com commit -qm "use env for db"
