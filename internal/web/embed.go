// SPDX-License-Identifier: Apache-2.0

package web

import "embed"

//go:embed all:dist
var spaFS embed.FS

//go:embed notices.txt
var NoticesText string
