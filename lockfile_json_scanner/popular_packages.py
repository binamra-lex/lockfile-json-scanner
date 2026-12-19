"""A small, hand-picked list of widely used npm packages. Typosquatters
target popular names, so this is what new/changed dependencies get compared
against for near-miss names (e.g. "lodahs", "expres", "reqest").

This is intentionally short — a few dozen heavily-depended-on packages, not
an attempt to mirror the full npm registry. Expanding it is the easiest way
to improve detection coverage later without touching any analyzer logic.
"""

POPULAR_PACKAGES = frozenset({
    "lodash", "react", "react-dom", "express", "request", "axios", "moment",
    "chalk", "commander", "debug", "glob", "yargs", "mkdirp", "rimraf",
    "semver", "uuid", "minimist", "inquirer", "colors", "bluebird",
    "core-js", "jquery", "vue", "angular", "typescript", "eslint",
    "prettier", "jest", "mocha", "chai", "sinon", "nodemon", "webpack",
    "babel-core", "socket.io", "redis", "mongoose", "sequelize", "pg",
    "mysql", "sqlite3", "dotenv", "cors", "body-parser", "multer",
    "passport", "bcrypt", "jsonwebtoken", "joi", "ajv", "classnames",
    "prop-types", "redux", "react-router", "next", "vite", "rollup",
    "gulp", "async", "underscore", "through2", "node-fetch", "ws",
    "nanoid", "date-fns",
})

# Real, widely used packages whose names happen to sit one edit away from a
# popular one ("preact" vs "react", "mysql2" vs "mysql", "nuxt" vs "next").
# They are never reported as typosquats. Extend this when a legitimate package
# you rely on gets flagged.
KNOWN_LEGITIMATE = frozenset({
    "color", "colour", "preact", "mysql2", "nuxt", "vuex", "react-is",
    "lodash-es", "globby", "uuidv4",
})

# Popular npm scopes. "@babel/core" is fine; "@babe1/core" is a squat on "@babel".
POPULAR_SCOPES = frozenset({
    "@babel", "@types", "@angular", "@nestjs", "@aws-sdk", "@emotion",
    "@testing-library", "@reduxjs", "@sentry", "@typescript-eslint",
    "@storybook", "@apollo", "@tanstack", "@fortawesome", "@octokit",
})

# A squat on the *scope* ("@babe1/core") is one attack; a squat on the
# *package name inside a legitimate scope* ("@babel/croe") is another, and
# checking only the scope misses it entirely. This is a small sample of
# well-known packages within each popular scope above, used to catch the
# second case. Not exhaustive — extend it the same way as POPULAR_PACKAGES.
POPULAR_SCOPED_PACKAGES = frozenset({
    "@babel/core", "@babel/preset-env", "@babel/runtime", "@babel/cli",
    "@babel/preset-react", "@babel/plugin-transform-runtime",
    "@types/node", "@types/react", "@types/jest", "@types/express",
    "@types/lodash",
    "@angular/core", "@angular/common", "@angular/cli", "@angular/router",
    "@nestjs/core", "@nestjs/common", "@nestjs/platform-express",
    "@aws-sdk/client-s3", "@aws-sdk/client-dynamodb", "@aws-sdk/client-sqs",
    "@emotion/react", "@emotion/styled",
    "@testing-library/react", "@testing-library/jest-dom",
    "@testing-library/user-event",
    "@reduxjs/toolkit",
    "@sentry/node", "@sentry/react",
    "@typescript-eslint/parser", "@typescript-eslint/eslint-plugin",
    "@storybook/react",
    "@apollo/client",
    "@tanstack/react-query",
    "@fortawesome/fontawesome-svg-core", "@fortawesome/react-fontawesome",
    "@octokit/rest",
})
