import { Link } from "react-router-dom";
import EmptyState from "../components/EmptyState.jsx";

export default function NotFoundPage() {
  return (
    <EmptyState
      icon="🔍"
      title="Page not found"
      message="The page you're looking for doesn't exist."
      action={
        <Link className="btn btn-primary" to="/">
          Back to projects
        </Link>
      }
    />
  );
}
