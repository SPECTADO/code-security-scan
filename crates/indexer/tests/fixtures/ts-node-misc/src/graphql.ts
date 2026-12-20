import { ApolloServer } from "@apollo/server";
import { resolvers } from "./resolvers";

export const server = new ApolloServer({ typeDefs: "type Query { user: String }", resolvers });
