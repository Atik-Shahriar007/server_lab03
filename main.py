
from fastapi import FastAPI, Depends, HTTPException, status
from sqlmodel import Session, select
from fastapi.security import OAuth2PasswordRequestForm

from database import get_session, create_db_and_tables
from models import User, Question, Answer
from schemas import UserCreate, UserPublic, Token, QuestionCreate, AnswerCreate
from auth import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user
)

import os
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="PeerBoard")

DEFAULT_ROLE = os.getenv("DEFAULT_ROLE", "student")


#Create the registration endpoint

@app.on_event("startup")
def on_startup():
    create_db_and_tables()


@app.post("/register", response_model=UserPublic, status_code=201)
def register(user_data: UserCreate, session: Session = Depends(get_session)):

    existing_user = session.exec(
        select(User).where(User.email == user_data.email)
    ).first()

    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")

    new_user = User(
        email=user_data.email,
        password_hash=hash_password(user_data.password),
        role=DEFAULT_ROLE
    )

    session.add(new_user)
    session.commit()
    session.refresh(new_user)

    return new_user

 #Implement login


@app.post("/login", response_model=Token)
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(get_session)
):
    user = session.exec(
        select(User).where(User.email == form_data.username)
    ).first()

    if not user or not verify_password(
        form_data.password, user.password_hash
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    access_token = create_access_token(user.id)

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }

#Create the /me endpoint

@app.get("/me", response_model=UserPublic)
def get_me(current_user: User = Depends(get_current_user)):
    return current_user

#Create a question (POST /questions)


@app.post("/questions", status_code=201)
def create_question(
    question_data: QuestionCreate,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session)
):
    if current_user.role != "student":
        raise HTTPException(status_code=403, detail="Only students can create questions")

    question = Question(
        title=question_data.title,
        body=question_data.body,
        course_code=question_data.course_code,
        tags=question_data.tags,
        author_id=current_user.id
    )

    session.add(question)
    session.commit()
    session.refresh(question)

    return question

#List all questions (GET /questions)


@app.get("/questions")
def list_questions(session: Session = Depends(get_session)):
    questions = session.exec(select(Question)).all()
    return questions

#Update a question (PUT /questions/{question_id})


@app.put("/questions/{question_id}")
def update_question(
    question_id: int,
    question_data: QuestionCreate,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session)
):
    if current_user.role != "student":
        raise HTTPException(status_code=403, detail="Only students can update questions")

    question = session.get(Question, question_id)

    if question is None:
        raise HTTPException(status_code=404, detail="Question not found")

    if question.author_id != current_user.id:
        raise HTTPException(status_code=403, detail="You can only update your own questions")

    question.title = question_data.title
    question.body = question_data.body
    question.course_code = question_data.course_code
    question.tags = question_data.tags

    session.add(question)
    session.commit()
    session.refresh(question)

    return question

#Add an answer (POST /questions/{question_id}/answers)


@app.post("/questions/{question_id}/answers", status_code=201)
def create_answer(
    question_id: int,
    answer_data: AnswerCreate,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session)
):
    question = session.get(Question, question_id)

    if question is None:
        raise HTTPException(status_code=404, detail="Question not found")

    answer = Answer(
        body=answer_data.body,
        question_id=question_id,
        author_id=current_user.id
    )

    session.add(answer)
    session.commit()
    session.refresh(answer)

    return answer

#Delete a question (DELETE /questions/{question_id})


@app.delete("/questions/{question_id}")
def delete_question(
    question_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session)
):
    if current_user.role != "moderator":
        raise HTTPException(status_code=403, detail="Only moderators can delete questions")

    question = session.get(Question, question_id)

    if question is None:
        raise HTTPException(status_code=404, detail="Question not found")

    existing_answer = session.exec(
        select(Answer).where(Answer.question_id == question_id)
    ).first()

    if existing_answer:
        raise HTTPException(status_code=409, detail="Cannot delete a question with answers")

    session.delete(question)
    session.commit()

    return {"message": "Question deleted"}





