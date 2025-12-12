const errorHandler = (err, req, res, next) => {
  // Log and return standardized error response
  console.error(err);
  const status = err.status || 500;
  res.status(status).json({
    message: err.message || "Internal server error",
  });
};

export default errorHandler;
