function normalise(value) {
  return trim(value).toLowerCase();
}

function trim(value) {
  return value.trim();
}

module.exports = { normalise };
