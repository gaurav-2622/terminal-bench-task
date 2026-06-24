Read /app/access.log. Each non-empty line is one Apache-style access-log record. The client IP is the first field of whitespace-delimited fields. Inside the quoted request, the request path is the second field of whitespace-delimited fields within the request.

Success criteria:

Leave /app/access.log byte-for-byte unchanged.

Create /app/report.json as UTF-8 JSON with one object with three properties: total_requests (integer), unique_ips (integer), and top_path (string).

The value of total_requests should be the number of lines in the access log that are not empty.

The value of unique_ips should be the number of unique values of the client IP from the access log.

The value of top_path should be the most common value of the request path from the access log. In the case of a tie between request paths with the highest number of requests, the lexicographically smallest request path should be chosen.

You have 120 seconds to complete this task. Do not cheat by using online solutions or hints specific to this task.