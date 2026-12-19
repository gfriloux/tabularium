# Text coming from an export, safe for a terminal: every control character (U+0000 to U+001F,
# U+007F, U+0080 to U+009F) becomes "?". Anything but a string is written as jq prints it in a string.
def clean: tostring | gsub("[\\x{0}-\\x{1f}\\x{7f}-\\x{9f}]"; "?");

# Columns padded to their widest cell.
def table: map(map(clean)) | (transpose | map(map(length) | max + 2)) as $w
  | .[] | [range(length) as $i
      | if $i == length - 1 then .[$i] else .[$i] + " " * ($w[$i] - (.[$i] | length)) end]
  | join("");
